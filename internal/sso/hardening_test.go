// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
