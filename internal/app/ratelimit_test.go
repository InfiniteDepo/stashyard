// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
)

// TestUpstreamRateLimitIs503: an upstream that rate limits for longer than the remote waits (a Retry-After past
// the rate-limit wait) is answered at once with a 503 and a Retry-After, in every format's error shape, with no
// upstream detail in the body; while the host backs off, further requests do not reach it.
func TestUpstreamRateLimitIs503(t *testing.T) {
	var hits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
		_, _ = w.Write([]byte("slow down, " + r.URL.Path))
	}))
	defer up.Close()
	n := cluster(t, 1)[0]
	for _, c := range []struct{ format, path, code string }{
		{"generic", "/generic/{r}/dist/pkg-1.0.tgz", ""},
		{"maven", "/maven/{r}/org/example/lib/1.0/lib-1.0.jar", ""},
		{"npm", "/npm/{r}/left-pad", ""},
		{"pypi", "/pypi/{r}/simple/requests/", ""},
		{"docker", "/v2/{r}/library/alpine/manifests/latest", "UNAVAILABLE"},
	} {
		t.Run(c.format, func(t *testing.T) {
			// Each remote on its own upstream host (a host's backoff is shared by its remotes).
			srv := httptest.NewServer(up.Config.Handler)
			defer srv.Close()
			name := c.format + "-limited"
			createRepo(t, n.url, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,"remote":{"url":%q}}`,
				name, c.format, srv.URL))
			before := hits.Load()
			for i := range 2 {
				r := do(t, "GET", n.url+strings.ReplaceAll(c.path, "{r}", name), nil, nil)
				if r.code != http.StatusServiceUnavailable {
					t.Fatalf("request %d: %d %q, want 503", i, r.code, r.body)
				}
				if s, err := strconv.Atoi(r.hdr.Get("Retry-After")); err != nil || s < 500 || s > 600 {
					t.Errorf("request %d: Retry-After %q, want the upstream's remaining wait (about 600)", i, r.hdr.Get("Retry-After"))
				}
				body := string(r.body)
				if strings.Contains(body, srv.URL) || strings.Contains(body, strings.TrimPrefix(srv.URL, "http://")) ||
					strings.Contains(body, "slow down") || strings.Contains(body, "429") {
					t.Errorf("request %d: the body leaks upstream details: %s", i, body)
				}
				if c.code != "" && !strings.Contains(body, c.code) {
					t.Errorf("request %d: body %s, want the %s code", i, body, c.code)
				}
			}
			if n := hits.Load() - before; n != 1 {
				t.Errorf("the upstream was asked %d times, want 1: the second request must wait for the host's backoff", n)
			}
		})
	}
}
