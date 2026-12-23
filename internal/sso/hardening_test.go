// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestStateCookieSecureAnyCase: the login state cookie is Secure for an https public URL whatever its case.
func TestStateCookieSecureAnyCase(t *testing.T) {
	for publicURL, want := range map[string]bool{"HTTPS://x.example": true, "https://x.example": true,
		"http://x.example": false} {
		s := &SSO{opts: Options{PublicURL: publicURL, Key: []byte(strings.Repeat("k", 32))}}
		w := httptest.NewRecorder()
		s.setState(w, loginState{Provider: "p"}, false)
		cs := w.Result().Cookies()
		if len(cs) != 1 || cs[0].Name != stateCookie || cs[0].Secure != want {
			t.Errorf("%s: state cookie %+v, want Secure %v", publicURL, cs, want)
		}
	}
}

// discoveryServer serves an OpenID Connect discovery document for its own URL.
func discoveryServer(t *testing.T, hits *atomic.Int32) *httptest.Server {
	t.Helper()
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		_ = json.NewEncoder(w).Encode(map[string]any{"issuer": srv.URL, "jwks_uri": srv.URL + "/keys",
			"authorization_endpoint": srv.URL + "/auth", "token_endpoint": srv.URL + "/token",
			"id_token_signing_alg_values_supported": []string{"RS256"}})
	}))
	t.Cleanup(srv.Close)
	return srv
}

// TestCIDiscoveryPerIssuer: an issuer that does not answer holds up only its own tokens, and a failed discovery is
// reused for a while instead of being retried for every token.
func TestCIDiscoveryPerIssuer(t *testing.T) {
	release := make(chan struct{})
	hanging := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case <-release:
		case <-r.Context().Done():
		}
	}))
	defer hanging.Close()
	defer close(release)
	var healthyHits atomic.Int32
	healthy := discoveryServer(t, &healthyHits)

	c := NewCIExchange(nil, nil)
	var skew atomic.Int64 // moves c's clock forward
	c.now = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	started := make(chan struct{})
	go func() {
		close(started)
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		_, _ = c.provider(ctx, hanging.URL)
	}()
	<-started
	time.Sleep(50 * time.Millisecond) // the hanging discovery is in flight

	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()
	p, err := c.provider(ctx, healthy.URL)
	if err != nil || p == nil {
		t.Fatalf("healthy issuer while another hangs: %v", err)
	}
	if _, err := c.provider(ctx, healthy.URL); err != nil || healthyHits.Load() != 1 {
		t.Errorf("a discovered issuer was asked again: %v, %d requests", err, healthyHits.Load())
	}

	// A caller waiting on the hanging issuer gives up when its own context ends.
	short, cancelShort := context.WithTimeout(context.Background(), 100*time.Millisecond)
	defer cancelShort()
	if _, err := c.provider(short, hanging.URL); err == nil {
		t.Error("discovery of a hanging issuer succeeded")
	}

	// A failed discovery is remembered for discoveryRetry, then tried again.
	var failingHits atomic.Int32
	failing := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		failingHits.Add(1)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer failing.Close()
	for range 3 {
		if _, err := c.provider(ctx, failing.URL); err == nil {
			t.Fatal("discovery of a failing issuer succeeded")
		}
	}
	if n := failingHits.Load(); n != 1 {
		t.Errorf("a failing issuer was asked %d times within discoveryRetry, want 1", n)
	}
	skew.Store(int64(discoveryRetry + time.Second))
	_, _ = c.provider(ctx, failing.URL)
	if n := failingHits.Load(); n != 2 {
		t.Errorf("a failing issuer was asked %d times after discoveryRetry, want 2", n)
	}
}

// TestCIExchangeErrorKinds: only bad tokens (unparsable, an issuer no rule names, a failed signature check) are
// ErrInvalidToken, which callers count as failed token checks; a verified token that matches no rule, a disabled
// service account and an issuer whose keys cannot be fetched are not.
func TestCIExchangeErrorKinds(t *testing.T) {
	ado := newFakeAzureDevOps(t)
	store := iam.NewStore(dbtest.New(t), nil)
	ctx := context.Background()
	if _, err := store.CreateGroup(ctx, &iam.Group{Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"publisher", "retired"} {
		if _, err := store.CreateUser(ctx, iam.NewUser{Username: u, Kind: iam.KindService, OwnerGroup: "ci"}); err != nil {
			t.Fatal(err)
		}
	}
	for name, sa := range map[string]string{"release": "publisher", "old": "retired"} {
		if _, err := store.PutTrustRule(ctx, &iam.TrustRule{Name: name, Issuer: ado.issuer(), Audience: "api://AzureADTokenExchange",
			Claims: map[string]string{"sub": "sc://org/project/" + name}, ServiceAccount: sa}); err != nil {
			t.Fatal(err)
		}
	}
	disabled := true
	if _, err := store.UpdateUser(ctx, "retired", iam.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	ex := NewCIExchange(store, ado.Client())
	other := newFakeIssuerAt(t, adoOrgID) // the same issuer URL shape, another key
	forged := other.token(t, "sc://org/project/release", func(c map[string]any) { c["iss"] = ado.issuer() })

	for name, c := range map[string]struct {
		raw     string
		invalid bool
	}{
		"not a JWT":         {"not-a-jwt", true},
		"issuer, no rule":   {ado.token(t, "sc://org/project/release", func(c map[string]any) { c["iss"] = "https://issuer.example" }), true},
		"bad signature":     {forged, true},
		"no matching rule":  {ado.token(t, "sc://org/project/other", nil), false},
		"disabled account":  {ado.token(t, "sc://org/project/old", nil), false},
		"matches, verified": {ado.token(t, "sc://org/project/release", nil), false},
	} {
		_, err := ex.Exchange(ctx, c.raw)
		if name == "matches, verified" {
			if err != nil {
				t.Errorf("%s: %v", name, err)
			}
			continue
		}
		if !errors.Is(err, ErrUntrusted) || errors.Is(err, ErrInvalidToken) != c.invalid {
			t.Errorf("%s: %v, want untrusted, invalid token %v", name, err, c.invalid)
		}
		if !c.invalid && !errors.Is(err, ErrNoMatchingRule) {
			t.Errorf("%s: %v, want no matching rule", name, err)
		}
	}

	// The issuer's keys cannot be fetched: untrusted, but not the token's fault.
	ex2 := NewCIExchange(store, ado.Client())
	if _, err := ex2.provider(ctx, ado.issuer()); err != nil {
		t.Fatal(err)
	}
	tok := ado.token(t, "sc://org/project/release", nil)
	ado.Close()
	if _, err := ex2.Exchange(ctx, tok); !errors.Is(err, ErrUntrusted) || errors.Is(err, ErrInvalidToken) {
		t.Errorf("keys unreachable: %v, want untrusted but not an invalid token", err)
	}
}
