// SPDX-License-Identifier: Apache-2.0

package app

import (
	"crypto/tls"
	"net/http"
	"net/http/httptest"
	"testing"
)

// TestSecurityHeaders: every response says nosniff, whatever the handler wrote; HSTS is sent when the server is
// reached over https, by TLS or behind a proxy that server.publicURL says terminates it, and never over plain http.
func TestSecurityHeaders(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Content-Type", "text/plain")
		http.Error(w, "nothing", http.StatusNotFound)
	})
	for _, c := range []struct {
		publicURL string
		tls, hsts bool
	}{
		{"https://registry.example.org", false, true},
		{"HTTPS://registry.example.org", false, true},
		{"http://registry.example.org", false, false},
		{"", false, false},
		{"", true, true},
		{"http://registry.example.org", true, true},
	} {
		r := httptest.NewRequest(http.MethodGet, "/x", nil)
		if c.tls {
			r.TLS = &tls.ConnectionState{}
		}
		w := httptest.NewRecorder()
		securityHeaders(inner, c.publicURL).ServeHTTP(w, r)
		if got := w.Header().Get("X-Content-Type-Options"); got != "nosniff" {
			t.Errorf("%q, TLS %v: X-Content-Type-Options = %q", c.publicURL, c.tls, got)
		}
		if got := w.Header().Get("Strict-Transport-Security"); (got == hstsValue) != c.hsts || (got != "" && got != hstsValue) {
			t.Errorf("%q, TLS %v: Strict-Transport-Security = %q", c.publicURL, c.tls, got)
		}
	}
}

// TestNoStoreOnAPI: responses under /api/ and /scim/ are no-store unless their handler says otherwise; other paths,
// such as the portal's hashed assets, keep their own caching.
func TestNoStoreOnAPI(t *testing.T) {
	inner := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ui/assets/index-abc.js":
			w.Header().Set("Cache-Control", "public, max-age=31536000, immutable")
		case "/api/v1/cacheable":
			w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
		}
		w.WriteHeader(http.StatusOK)
	})
	for path, want := range map[string]string{
		"/api/v1/auth/me":         "no-store",
		"/api/v1/tokens":          "no-store",
		"/scim/v2/Users":          "no-store",
		"/api/v1/cacheable":       "private, max-age=0, must-revalidate",
		"/ui/assets/index-abc.js": "public, max-age=31536000, immutable",
		"/ui/":                    "",
		"/apiary":                 "",
	} {
		w := httptest.NewRecorder()
		securityHeaders(inner, "").ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		if got := w.Header().Get("Cache-Control"); got != want {
			t.Errorf("%s: Cache-Control = %q, want %q", path, got, want)
		}
	}
}
