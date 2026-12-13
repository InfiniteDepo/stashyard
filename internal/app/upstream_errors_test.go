// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
)

const sonatypeRateLimit = "Your ip has exceeded rate limits. Find out more here https://central.sonatype.org/faq/429-error/"

// pageUpstream is a fake upstream that serves files, or, while it is failing, answers every request for a known
// file with HTTP 200 and an error page instead (as a rate-limited Maven Central does).
type pageUpstream struct {
	*httptest.Server
	mu       sync.Mutex
	files    map[string][]byte
	types    map[string]string // Content-Type per path; default application/octet-stream
	status   map[string]int    // a status to answer instead of the file
	hits     map[string]int
	page     string // body of the error page
	pageType string // its Content-Type
	failing  atomic.Bool
}

func newPageUpstream(t *testing.T, page, pageType string) *pageUpstream {
	u := &pageUpstream{files: map[string][]byte{}, types: map[string]string{}, status: map[string]int{},
		hits: map[string]int{}, page: page, pageType: pageType}
	u.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		u.mu.Lock()
		u.hits[r.URL.Path]++
		data, ok := u.files[r.URL.Path]
		ct := u.types[r.URL.Path]
		code := u.status[r.URL.Path]
		u.mu.Unlock()
		switch {
		case code != 0:
			w.WriteHeader(code)
		case !ok:
			http.NotFound(w, r)
		case u.failing.Load():
			w.Header().Set("Content-Type", u.pageType)
			_, _ = w.Write([]byte(u.page))
		default:
			if ct == "" {
				ct = "application/octet-stream"
			}
			w.Header().Set("Content-Type", ct)
			_, _ = w.Write(data)
		}
	}))
	t.Cleanup(u.Close)
	return u
}

func (u *pageUpstream) set(p string, data []byte) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.files[p] = data
}

func (u *pageUpstream) setStatus(p string, code int) {
	u.mu.Lock()
	defer u.mu.Unlock()
	u.status[p] = code
}

func (u *pageUpstream) count(p string) int {
	u.mu.Lock()
	defer u.mu.Unlock()
	return u.hits[p]
}

// assertNotCached fails unless repository rp has no artifact at path and no blob holds page.
func assertNotCached(t *testing.T, n *node, rp, path, page string) {
	t.Helper()
	var arts, blobs int
	err := n.app.Pool.QueryRow(context.Background(), `SELECT
		(SELECT count(*) FROM artifacts a JOIN repositories r ON r.id = a.repository_id WHERE r.name = $1 AND a.path = $2),
		(SELECT count(*) FROM blobs WHERE digest = $3)`, rp, path, "sha256:"+sha256Hex([]byte(page))).Scan(&arts, &blobs)
	if err != nil {
		t.Fatal(err)
	}
	if arts != 0 || blobs != 0 {
		t.Errorf("%s/%s: %d artifacts and %d blobs of the error page cached, want none", rp, path, arts, blobs)
	}
}

// TestMavenRemoteRateLimitPage: Maven Central rate-limits by answering 200 with a text page, for the jar and its
// checksum files alike. Nothing is cached, the client gets a retryable 502, and once the upstream recovers the real
// jar is served.
func TestMavenRemoteRateLimitPage(t *testing.T) {
	for _, c := range []struct {
		name, page, ct string
	}{
		// Caught by the fetcher's rate-limit heuristic (and by the checksum check behind it).
		{"sonatype", sonatypeRateLimit, "text/plain"},
		// A page no heuristic knows, sent as a binary: only the checksum check catches it.
		{"unknown page", "<html><body>Service temporarily unavailable</body></html>", "application/octet-stream"},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := cluster(t, 1)[0]
			up := newPageUpstream(t, c.page, c.ct)
			jar := []byte("PK\x03\x04 commons-lang3 3.17.0")
			base := "/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar"
			up.set(base, jar)
			up.set(base+".sha1", []byte(sha1Hex(jar)))
			createRepo(t, n.url, `{"name":"central","format":"maven","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)

			up.failing.Store(true)
			if r := do(t, "GET", n.url+"/maven/central"+base, nil, nil); r.code != http.StatusBadGateway {
				t.Errorf("rate-limited GET = %d %q, want 502", r.code, r.body)
			}
			assertNotCached(t, n, "central", strings.TrimPrefix(base, "/"), c.page)

			up.failing.Store(false)
			r := do(t, "GET", n.url+"/maven/central"+base, nil, nil)
			if r.code != 200 || string(r.body) != string(jar) {
				t.Fatalf("after recovery = %d %q", r.code, r.body)
			}
		})
	}
}

// TestMavenRemoteChecksums: the upstream's .sha256 is preferred to its .sha1; a checksum file the upstream fails to
// serve fails the fetch (502, not cached); only when every checksum file is missing is a file cached unverified,
// which is counted.
func TestMavenRemoteChecksums(t *testing.T) {
	n := cluster(t, 1)[0]
	up := newPageUpstream(t, "", "")
	createRepo(t, n.url, `{"name":"central","format":"maven","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)
	file := func(v string) (string, []byte) {
		return fmt.Sprintf("/com/example/lib/%s/lib-%s.jar", v, v), []byte("PK\x03\x04 lib " + v)
	}

	// .sha256 right, .sha1 wrong: verified against the .sha256, the .sha1 is not asked for.
	p, jar := file("1.0")
	up.set(p, jar)
	up.set(p+".sha256", []byte(sha256Hex(jar)+"  lib-1.0.jar\n"))
	up.set(p+".sha1", []byte(sha1Hex([]byte("other"))))
	mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil)
	if up.count(p+".sha1") != 0 {
		t.Errorf(".sha1 asked for although the .sha256 verified the file")
	}

	// .sha256 wrong: refused.
	p, jar = file("2.0")
	up.set(p, jar)
	up.set(p+".sha256", []byte(sha256Hex([]byte("other"))))
	mustDo(t, 502, "GET", n.url+"/maven/central"+p, "", nil)

	// No .sha256: the .sha1 is checked.
	p, jar = file("3.0")
	up.set(p, jar)
	up.set(p+".sha1", []byte(sha1Hex([]byte("other"))))
	mustDo(t, 502, "GET", n.url+"/maven/central"+p, "", nil)
	up.set(p+".sha1", []byte(sha1Hex(jar)))
	mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil)

	// The upstream fails on the checksum: not cached, 502, and served once the checksum can be read.
	p, jar = file("4.0")
	up.set(p, jar)
	up.set(p+".sha1", []byte(sha1Hex(jar)))
	up.setStatus(p+".sha1", http.StatusInternalServerError)
	mustDo(t, 502, "GET", n.url+"/maven/central"+p, "", nil)
	assertNotCached(t, n, "central", strings.TrimPrefix(p, "/"), "")
	up.setStatus(p+".sha1", 0)
	mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil)

	// No checksum at all (404 on both): cached unverified, logged and counted.
	p, jar = file("5.0")
	up.set(p, jar)
	if r := mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil); string(r.body) != string(jar) {
		t.Errorf("unverified file = %q", r.body)
	}
	m := mustDo(t, 200, "GET", n.url+"/metrics", "", admin)
	if v, _ := metric(string(m.body), "stashyard_upstream_unverified_total", `format="maven"`, `upstream="central"`); v != 1 {
		t.Errorf("stashyard_upstream_unverified_total = %v, want 1", v)
	}
}
