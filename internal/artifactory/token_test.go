// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"errors"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

func TestParseTokenForm(t *testing.T) {
	for _, c := range []struct {
		form  string
		scope string
		life  time.Duration
		user  string
	}{
		{"", "member-of-groups:*", time.Hour, ""},
		{"username=dana&scope=member-of-groups%3A*&expires_in=3600&refreshable=true", "member-of-groups:*", time.Hour, "dana"},
		{"scope=api%3A*+member-of-groups%3A*&expires_in=60&grant_type=client_credentials", "api:* member-of-groups:*", time.Minute, ""},
		{"scope=applied-permissions%2Fuser&refreshable=false", "applied-permissions/user", time.Hour, ""},
	} {
		v, err := url.ParseQuery(c.form)
		if err != nil {
			t.Fatal(err)
		}
		got, err := parseTokenForm(v)
		if err != nil || got.scope != c.scope || got.life != c.life || got.username != c.user {
			t.Errorf("%q = %+v, %v", c.form, got, err)
		}
	}
	for _, form := range []string{
		"expires_in=0", "expires_in=-1", "expires_in=1h", "expires_in=99999999999999",
		"grant_type=refresh_token", "grant_type=password", "refresh_token=x", "access_token=x",
		"audience=jfrt%40*", "scope=member-of-groups%3Areaders", "scope=applied-permissions%2Fadmin",
		"refreshable=maybe", "description=x", "username=a&username=b",
	} {
		v, _ := url.ParseQuery(form)
		if _, err := parseTokenForm(v); !errors.Is(err, httpx.ErrBadRequest) || httpx.Status(err) != 400 {
			t.Errorf("%q = %v, want 400", form, err)
		}
	}
}

// TestTokenBody: a key used to ask for a token caps its expiry; otherwise the lifetime asked for is sent.
func TestTokenBody(t *testing.T) {
	now := time.Date(2026, 12, 25, 10, 0, 0, 0, time.UTC)
	req := &tokenRequest{life: time.Hour}
	soon, later := now.Add(10*time.Minute), now.Add(48*time.Hour)
	for _, c := range []struct {
		name string
		p    *auth.Principal
		at   *time.Time
		in   string
	}{
		{"password", &auth.Principal{Method: auth.MethodPassword, User: &iam.User{Username: "dana"}}, nil, "1h0m0s"},
		{"key expiring later", &auth.Principal{Token: &iam.Token{ExpiresAt: &later}}, nil, "1h0m0s"},
		{"key never expiring", &auth.Principal{Token: &iam.Token{}}, nil, "1h0m0s"},
		{"key expiring sooner", &auth.Principal{Token: &iam.Token{ExpiresAt: &soon}}, &soon, ""},
	} {
		b := tokenBody(req, c.p, now)
		if b.Name != tokenName || b.ExpiresIn != c.in || (c.at == nil) != (b.ExpiresAt == nil) ||
			(c.at != nil && !b.ExpiresAt.Equal(*c.at)) {
			t.Errorf("%s: %+v", c.name, b)
		}
	}
}

func TestIsForm(t *testing.T) {
	for ct, want := range map[string]bool{
		"application/x-www-form-urlencoded":                true,
		"Application/X-WWW-Form-Urlencoded; charset=utf-8": true,
		"application/json":                                 false,
		"":                                                 false,
		"multipart/form-data; boundary=x":                  false,
	} {
		if isForm(ct) != want {
			t.Errorf("isForm(%q) = %v", ct, !want)
		}
	}
}

func TestRecorder(t *testing.T) {
	rec := &recorder{header: map[string][]string{}}
	rec.WriteHeader(http.StatusConflict)
	rec.WriteHeader(http.StatusOK)
	_, _ = rec.Write([]byte(`{"error":"exists"}`))
	if status, msg, failed := rec.failure(); !failed || status != 409 || msg != "exists" {
		t.Errorf("failure = %d %q %v", status, msg, failed)
	}
	big := &recorder{header: map[string][]string{}}
	if n, err := big.Write([]byte(strings.Repeat("x", maxErrorBody+10))); n != maxErrorBody+10 || err != nil ||
		big.body.Len() != maxErrorBody {
		t.Errorf("large body: %d %v, kept %d", n, err, big.body.Len())
	}
	if _, _, failed := big.failure(); failed {
		t.Error("a 200 is a failure")
	}
	plain := &recorder{header: map[string][]string{}}
	plain.WriteHeader(http.StatusInternalServerError)
	if _, msg, _ := plain.failure(); msg != "Internal Server Error" {
		t.Errorf("no JSON body: %q", msg)
	}
}
