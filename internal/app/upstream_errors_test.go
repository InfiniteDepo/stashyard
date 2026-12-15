// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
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
// checksum files alike. Nothing is cached; a page the heuristic knows is retried like a 429 for the remote's
// rate-limit wait and then answered 503 with Retry-After, one only the checksum check catches is a retryable 502;
// once the upstream recovers the real jar is served.
func TestMavenRemoteRateLimitPage(t *testing.T) {
	for _, c := range []struct {
		name, page, ct string
		want           int
	}{
		// Caught by the fetcher's rate-limit heuristic (and by the checksum check behind it).
		{"sonatype", sonatypeRateLimit, "text/plain", http.StatusServiceUnavailable},
		// A plain-text page no heuristic knows, sent as a binary: only the checksum check catches it.
		{"unknown page", "Service temporarily unavailable, try again later", "application/octet-stream", http.StatusBadGateway},
	} {
		t.Run(c.name, func(t *testing.T) {
			n := cluster(t, 1)[0]
			up := newPageUpstream(t, c.page, c.ct)
			jar := []byte("PK\x03\x04 commons-lang3 3.17.0")
			base := "/org/apache/commons/commons-lang3/3.17.0/commons-lang3-3.17.0.jar"
			up.set(base, jar)
			up.set(base+".sha1", []byte(sha1Hex(jar)))
			createRepo(t, n.url, `{"name":"central","format":"maven","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`","rateLimitWait":"2s"}}`)

			up.failing.Store(true)
			r := do(t, "GET", n.url+"/maven/central"+base, nil, nil)
			if r.code != c.want {
				t.Errorf("rate-limited GET = %d %q, want %d", r.code, r.body, c.want)
			}
			if c.want == http.StatusServiceUnavailable && r.hdr.Get("Retry-After") == "" {
				t.Errorf("rate-limited GET: no Retry-After")
			}
			assertNotCached(t, n, "central", strings.TrimPrefix(base, "/"), c.page)

			up.failing.Store(false)
			// The host may still be backing off from the last rate limit: come back as the 503 says.
			for deadline := time.Now().Add(15 * time.Second); ; {
				r = do(t, "GET", n.url+"/maven/central"+base, nil, nil)
				if r.code != http.StatusServiceUnavailable || time.Now().After(deadline) {
					break
				}
				secs, _ := strconv.Atoi(r.hdr.Get("Retry-After"))
				time.Sleep(time.Duration(secs) * time.Second)
			}
			if r.code != 200 || string(r.body) != string(jar) {
				t.Fatalf("after recovery = %d %q", r.code, r.body)
			}
		})
	}
}

// TestMavenRemoteChecksums: the upstream's .sha256 is preferred to its .sha1; a checksum file the upstream fails to
// serve fails the fetch (502, not cached); only when every checksum file is missing (or refused, 403) is a file
// cached unverified, which is counted. Signatures are checked for their armour; a .pom that mentions the
// rate-limit text is not mistaken for the page.
func TestMavenRemoteChecksums(t *testing.T) {
	n := cluster(t, 1)[0]
	up := newPageUpstream(t, "", "")
	createRepo(t, n.url, `{"name":"central","format":"maven","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)
	file := func(v string) (string, []byte) {
		return fmt.Sprintf("/com/example/lib/%s/lib-%s.jar", v, v), []byte("PK\x03\x04 lib " + v)
	}
	// The counter belongs to the process: what earlier runs of this test (go test -count) counted is still in it.
	unverified := func() float64 {
		m := mustDo(t, 200, "GET", n.url+"/metrics", "", admin)
		v, _ := metric(string(m.body), "stashyard_upstream_unverified_total", `format="maven"`, `upstream="central"`)
		return v
	}
	unverifiedBefore := unverified()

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

	// Checksums refused (403, as object stores without list permission answer for a missing object): like missing.
	p, jar = file("6.0")
	up.set(p, jar)
	up.setStatus(p+".sha256", http.StatusForbidden)
	up.setStatus(p+".sha1", http.StatusForbidden)
	if r := mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil); string(r.body) != string(jar) {
		t.Errorf("file with refused checksums = %q", r.body)
	}

	// A signature is checked for its armour, without asking for checksums of it.
	p = "/com/example/lib/7.0/lib-7.0.jar.asc"
	up.set(p, []byte("-----BEGIN PGP SIGNATURE-----\n\niQEz...\n-----END PGP SIGNATURE-----\n"))
	mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil)
	if c := up.count(p+".sha256") + up.count(p+".sha1"); c != 0 {
		t.Errorf("%d checksum requests for a signature, want 0", c)
	}
	p = "/com/example/lib/7.0/lib-7.0.pom.asc"
	up.set(p, []byte("Service temporarily unavailable"))
	mustDo(t, 502, "GET", n.url+"/maven/central"+p, "", nil)
	assertNotCached(t, n, "central", strings.TrimPrefix(p, "/"), "Service temporarily unavailable")

	// A .pom that merely mentions the rate-limit text is a document, not the page: cached and served.
	p = "/com/example/limiter/1.0/limiter-1.0.pom"
	pom := `<?xml version="1.0"?><project><artifactId>limiter</artifactId>` +
		`<description>Answers "Your IP has exceeded rate limits" to clients over quota.</description></project>`
	up.set(p, []byte(pom))
	up.set(p+".sha1", []byte(sha1Hex([]byte(pom))))
	for range 2 {
		if r := mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil); string(r.body) != pom {
			t.Errorf("pom = %q", r.body)
		}
	}
	if c := up.count(p); c != 1 {
		t.Errorf("pom fetched %d times, want 1 (cached)", c)
	}

	// No checksum at all (404 on both): cached unverified, logged and counted.
	p, jar = file("5.0")
	up.set(p, jar)
	if r := mustDo(t, 200, "GET", n.url+"/maven/central"+p, "", nil); string(r.body) != string(jar) {
		t.Errorf("unverified file = %q", r.body)
	}
	if v := unverified() - unverifiedBefore; v != 2 {
		t.Errorf("stashyard_upstream_unverified_total went up by %v, want 2 (refused and missing checksums)", v)
	}
}

// servesBinaries labels the answers of a fake upstream for binary archives application/octet-stream, as real
// upstreams do. Without it Go sniffs a fixture's text placeholder for a .tgz or .whl as text/plain, which the
// fetcher refuses as an error page.
func servesBinaries(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for _, ext := range []string{".jar", ".zip", ".tgz", ".gz", ".whl", ".nupkg", ".gem", ".rz", ".deb", ".rpm", ".box", ".crate", ".apk"} {
			if strings.HasSuffix(r.URL.Path, ext) {
				w.Header().Set("Content-Type", "application/octet-stream")
				break
			}
		}
		h.ServeHTTP(w, r)
	})
}

// TestRemoteFormatsFailClosed: for each format whose files are kept for good, an upstream that answers with an error
// page (sent as a binary, so only the format's own check can catch it) while its metadata lacks a usable checksum
// gets a 502 and nothing cached; once the upstream recovers, the real file is served.
func TestRemoteFormatsFailClosed(t *testing.T) {
	const page = "Service temporarily unavailable, try again later"
	var recovered atomic.Bool
	tgz := []byte("\x1f\x8b\x08\x00 a real archive")
	info := []byte(`{"Version":"v1.0.0","Time":"2026-01-01T00:00:00Z"}`)
	gomod := []byte("module example.org/lib\n\ngo 1.22\n")
	tile := make([]byte, 256*32)
	hfFile := []byte(`{"model_type":"bert"}`)
	const hfSHA = "0123456789abcdef0123456789abcdef01234567"
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ok := recovered.Load()
		serve := func(real []byte) {
			w.Header().Set("Content-Type", "application/octet-stream")
			if ok {
				_, _ = w.Write(real)
			} else {
				_, _ = w.Write([]byte(page))
			}
		}
		switch r.URL.Path {
		case "/npm/lib": // npm packument: no shasum or integrity until the upstream recovers
			dist := map[string]any{"tarball": up.URL + "/npm/lib/-/lib-1.0.0.tgz"}
			if ok {
				dist["shasum"] = sha1Hex(tgz)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "lib", "dist-tags": map[string]string{"latest": "1.0.0"},
				"versions": map[string]any{"1.0.0": map[string]any{"name": "lib", "version": "1.0.0", "dist": dist}}})
		case "/npm/lib/-/lib-1.0.0.tgz", "/pypi/files/lib-1.0.tar.gz", "/helm/charts/lib-1.0.0.tgz":
			serve(tgz)
		case "/pypi/simple/lib/": // a malformed sha256 until the upstream recovers
			hash := "not-a-sha256"
			if ok {
				hash = sha256Hex(tgz)
			}
			w.Header().Set("Content-Type", "text/html")
			_, _ = fmt.Fprintf(w, `<a href="/pypi/files/lib-1.0.tar.gz#sha256=%s">lib-1.0.tar.gz</a>`, hash)
		case "/helm/index.yaml": // a malformed digest until the upstream recovers
			digest := "sha256:not-a-digest"
			if ok {
				digest = sha256Hex(tgz)
			}
			_, _ = fmt.Fprintf(w, "apiVersion: v1\nentries:\n  lib:\n  - {name: lib, version: 1.0.0, digest: %q, urls: [charts/lib-1.0.0.tgz]}\n", digest)
		case "/go/example.org/lib/@v/v1.0.0.info":
			serve(info)
		case "/go/example.org/lib/@v/v1.0.0.mod":
			serve(gomod)
		case "/tile/8/0/000":
			serve(tile)
		case "/hf/api/models/acme/m/revision/main": // no git blob ID until the upstream recovers
			sib := map[string]any{"rfilename": "config.json", "size": len(hfFile)}
			if ok {
				sib["blobId"] = gitBlob(hfFile)
			}
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "acme/m", "sha": hfSHA, "siblings": []any{sib}})
		case "/hf/acme/m/resolve/" + hfSHA + "/config.json":
			serve(hfFile)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	host := strings.TrimPrefix(up.URL, "http://")

	n := cluster(t, 1)[0]
	for _, f := range []struct{ name, format, path string }{
		{"npm-up", "npm", "/npm"}, {"pypi-up", "pypi", "/pypi"}, {"helm-up", "helm", "/helm"},
		{"go-up", "go", "/go"}, {"hf-up", "huggingface", "/hf"},
	} {
		createRepo(t, n.url, fmt.Sprintf(`{"name":%q,"format":%q,"kind":"remote","anonymousRead":true,
			"remote":{"url":%q,"metadataTTL":"1s","fileHosts":[%q]}}`, f.name, f.format, up.URL+f.path, host))
	}
	files := []struct {
		url  string
		want []byte
	}{
		{"/npm/npm-up/lib/-/lib-1.0.0.tgz", tgz},
		{"/pypi/pypi-up/packages/lib/lib-1.0.tar.gz", tgz},
		{"/helm/helm-up/charts/lib-1.0.0.tgz", tgz},
		{"/go/go-up/example.org/lib/@v/v1.0.0.info", info},
		{"/go/go-up/example.org/lib/@v/v1.0.0.mod", gomod},
		{"/go/go-up/sumdb/" + host + "/tile/8/0/000", tile},
		{"/huggingface/hf-up/acme/m/resolve/main/config.json", hfFile},
	}
	for _, f := range files {
		if r := do(t, "GET", n.url+f.url, nil, admin); r.code != http.StatusBadGateway {
			t.Errorf("%s with an error page upstream = %d %.80q, want 502", f.url, r.code, r.body)
		}
	}
	assertNotCached(t, n, "", "", page)

	recovered.Store(true)
	time.Sleep(1100 * time.Millisecond) // past the metadata TTL
	for _, f := range files {
		if r := do(t, "GET", n.url+f.url, nil, admin); r.code != 200 || string(r.body) != string(f.want) {
			t.Errorf("%s after recovery = %d %.80q", f.url, r.code, r.body)
		}
	}
}
