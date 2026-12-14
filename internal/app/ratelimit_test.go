// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"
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
				body, _, _ := strings.Cut(string(r.body), "(request ID") // a random ID may hold any digits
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

// TestCachedServedWhileRateLimited: past its TTL, cached metadata (an npm packument, a Docker tag) is served at once
// while the upstream rate limits, not after the rate-limit wait.
func TestCachedServedWhileRateLimited(t *testing.T) {
	var limited atomic.Bool
	config := `{"os":"linux"}`
	man := imageManifest("sha256:"+sum([]byte(config)), len(config), nil, nil)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if limited.Load() {
			w.WriteHeader(http.StatusTooManyRequests) // no Retry-After: a backoff well inside the wait
			return
		}
		switch r.URL.Path {
		case "/left-pad":
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "left-pad", "dist-tags": map[string]string{"latest": "1.0.0"},
				"versions": map[string]any{"1.0.0": map[string]any{"name": "left-pad", "version": "1.0.0", "dist": npmDist([]byte("tgz"))}}})
		case "/v2/":
		case "/v2/team/app/manifests/latest":
			w.Header().Set("Content-Type", ociManifest)
			w.Header().Set("Docker-Content-Digest", "sha256:"+sum(man))
			if r.Method != http.MethodHead {
				_, _ = w.Write(man)
			}
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	n := cluster(t, 1)[0]
	// A wait short enough that a regression fails in seconds, long enough to tell from serving at once.
	remoteOf := `"remote":{"url":%q,"metadataTTL":"1s","rateLimitWait":"10s"}`
	createRepo(t, n.url, fmt.Sprintf(`{"name":"js-cached","format":"npm","kind":"remote","anonymousRead":true,`+remoteOf+`}`, up.URL))
	createRepo(t, n.url, fmt.Sprintf(`{"name":"hub-cached","format":"docker","kind":"remote","anonymousRead":true,`+remoteOf+`}`, up.URL))
	paths := []string{"/npm/js-cached/left-pad", "/v2/hub-cached/team/app/manifests/latest"}
	for _, p := range paths {
		mustDo(t, 200, "GET", n.url+p, "", nil)
	}
	limited.Store(true)
	time.Sleep(1100 * time.Millisecond) // past the TTL
	for _, p := range paths {
		start := time.Now()
		mustDo(t, 200, "GET", n.url+p, "", nil)
		if d := time.Since(start); d > 2*time.Second {
			t.Errorf("%s: the cached copy took %v, want it at once while the upstream rate limits", p, d)
		}
	}
}
