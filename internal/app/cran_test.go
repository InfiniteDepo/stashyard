// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/md5" //nolint:gosec // R's indexes give MD5 sums
	"encoding/hex"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// cranSource is a source package: <name>/DESCRIPTION and an R file, as R CMD build makes.
func cranSource(t *testing.T, name, description string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for p, body := range map[string]string{name + "/DESCRIPTION": description, name + "/R/hello.R": "hello <- function() 1\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: p, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// cranWindows is a Windows binary package.
func cranWindows(t *testing.T, name, description string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	w, err := zw.Create(name + "/DESCRIPTION")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = io.WriteString(w, description)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func md5Hex(b []byte) string {
	s := md5.Sum(b) //nolint:gosec // R's indexes give MD5 sums
	return hex.EncodeToString(s[:])
}

func gzipped(t *testing.T, s string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = io.WriteString(zw, s)
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func gunzipped(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// TestCranRepository covers uploads (checked against their DESCRIPTION, immutable), the source and binary
// indexes, downloads also from Archive/, a remote (index cached, packages fetched once and checked against the
// index's MD5, older versions from the upstream's Archive/, a broken index never replacing the cached one), a
// virtual repository without remote versions of a locally hosted package (also nested), a path-limited reader and
// deletes.
func TestCranRepository(t *testing.T) {
	var broken atomic.Bool
	var hits, archiveHits atomic.Int32
	remotePkg := cranSource(t, "remotepkg", "Package: remotepkg\nVersion: 1.0-2\nLicense: MIT\n")
	oldPkg := cranSource(t, "remotepkg", "Package: remotepkg\nVersion: 0.9\nLicense: MIT\n")
	index := "Package: remotepkg\nVersion: 1.0-2\nImports: utils\nLicense: MIT\nMD5sum: " + md5Hex(remotePkg) + "\nNeedsCompilation: no\n\n" +
		"Package: badsum\nVersion: 1.0\nMD5sum: " + strings.Repeat("0", 32) + "\n\n" +
		"Package: hello\nVersion: 9.0\nMD5sum: " + strings.Repeat("0", 32) + "\n\n" +
		"Package: elsewhere\nVersion: 1.0\nPath: Other\n"
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/src/contrib/PACKAGES.gz":
			if broken.Load() {
				// Back off for a second (the page is retried like a 429), so the host is not still backing off
				// past the next request's rate-limit wait.
				w.Header().Set("Retry-After", "1")
				_, _ = w.Write([]byte("<html>maintenance</html>"))
				return
			}
			_, _ = w.Write(gzipped(t, index))
		case "/src/contrib/remotepkg_1.0-2.tar.gz":
			hits.Add(1)
			_, _ = w.Write(remotePkg)
		case "/src/contrib/Archive/remotepkg/remotepkg_0.9.tar.gz":
			archiveHits.Add(1)
			_, _ = w.Write(oldPkg)
		case "/src/contrib/badsum_1.0.tar.gz", "/src/contrib/hello_9.0.tar.gz":
			// Another archive (gzip magic, so not taken for a rate-limit page): its checksum differs.
			_, _ = w.Write([]byte("\x1f\x8b\x08\x00 other bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"cran-local","format":"cran","kind":"local"}`)
	// A short rate-limit wait: the broken index below is an HTML page, retried like a 429 until the wait is over.
	createRepo(t, a, `{"name":"cran-remote","format":"cran","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s","rateLimitWait":"2s"}}`)
	createRepo(t, a, `{"name":"crans","format":"cran","kind":"virtual","virtual":{"members":["cran-local","cran-remote"],"defaultDeploy":"cran-local"}}`)

	// Uploads through the virtual repository.
	desc := "Package: hello\nType: Package\nTitle: Hello\nVersion: 1.0.0\nDepends: R (>= 4.0)\nImports: remotepkg,\n    utils\nLicense: MIT\nNeedsCompilation: no\n"
	src := cranSource(t, "hello", desc)
	put := b + "/cran/crans/src/contrib/hello_1.0.0.tar.gz"
	if r := mustDo(t, 401, "PUT", put, string(src), nil); !strings.HasPrefix(r.hdr.Get("WWW-Authenticate"), "Basic") {
		t.Errorf("401 asks for %q", r.hdr.Get("WWW-Authenticate"))
	}
	mustDo(t, 201, "PUT", put, string(src), admin)
	mustDo(t, 201, "PUT", put, string(src), admin) // the same file again
	mustDo(t, 409, "PUT", put, string(cranSource(t, "hello", strings.Replace(desc, "Title: Hello", "Title: Changed", 1))), admin)
	mustDo(t, 400, "PUT", put, string(cranSource(t, "hello", desc+"Version: 2.0\n")), admin)  // two versions
	mustDo(t, 400, "PUT", b+"/cran/crans/src/contrib/hello_1.0.1.tar.gz", string(src), admin) // DESCRIPTION says 1.0.0
	mustDo(t, 400, "PUT", b+"/cran/crans/src/contrib/hello_1.0.1.tar.gz", "not a package", admin)
	mustDo(t, 400, "PUT", b+"/cran/crans/src/contrib/other_1.0.0.tar.gz", string(cranSource(t, "hello", strings.Replace(desc, "hello", "other", 1))), admin)
	mustDo(t, 400, "PUT", b+"/cran/crans/bin/windows/contrib/4.5/hello_1.0.0.zip", string(cranWindows(t, "hello", desc)), admin) // not built
	mustDo(t, 404, "PUT", b+"/cran/crans/src/contrib/hello_1.0.0.zip", string(src), admin)
	mustDo(t, 405, "PUT", a+"/cran/cran-remote/src/contrib/hello_1.0.0.tar.gz", string(src), admin)
	older := cranSource(t, "hello", strings.Replace(desc, "1.0.0", "0.9.0", 1))
	mustDo(t, 201, "PUT", b+"/cran/cran-local/src/contrib/hello_0.9.0.tar.gz", string(older), admin)
	win := cranWindows(t, "hello", desc+"Built: R 4.5.0; ; 2026-01-01 00:00:00 UTC; windows\n")
	mustDo(t, 201, "PUT", b+"/cran/crans/bin/windows/contrib/4.5/hello_1.0.0.zip", string(win), admin)

	// The local indexes: the highest version, the index fields and the file's MD5.
	got := string(mustDo(t, 200, "GET", b+"/cran/cran-local/src/contrib/PACKAGES", "", admin).body)
	want := "Package: hello\nVersion: 1.0.0\nDepends: R (>= 4.0)\nImports: remotepkg,\n    utils\nLicense: MIT\nMD5sum: " + md5Hex(src) + "\nNeedsCompilation: no\n"
	if got != want {
		t.Errorf("local index = %q, want %q", got, want)
	}
	r := mustDo(t, 200, "GET", b+"/cran/cran-local/src/contrib/PACKAGES.gz", "", admin)
	if gunzipped(t, r.body) != want || r.hdr.Get("Content-Type") != "application/gzip" {
		t.Errorf("PACKAGES.gz = %q (%s)", gunzipped(t, r.body), r.hdr.Get("Content-Type"))
	}
	mustDo(t, 404, "GET", b+"/cran/cran-local/src/contrib/PACKAGES.rds", "", admin)
	if got := string(mustDo(t, 200, "GET", b+"/cran/crans/bin/windows/contrib/4.5/PACKAGES", "", admin).body); !strings.Contains(got, "Built: R 4.5.0") ||
		!strings.Contains(got, "MD5sum: "+md5Hex(win)) {
		t.Errorf("windows index = %q", got)
	}
	if got := string(mustDo(t, 200, "GET", b+"/cran/crans/bin/windows/contrib/4.4/PACKAGES", "", admin).body); got != "" {
		t.Errorf("empty index = %q", got)
	}
	for _, p := range []string{"src/contrib/hello_1.0.0.tar.gz", "src/contrib/Archive/hello/hello_0.9.0.tar.gz"} {
		if r := mustDo(t, 200, "GET", b+"/cran/crans/"+p, "", admin); !bytes.Equal(r.body, src) && !bytes.Equal(r.body, older) {
			t.Errorf("%s differs", p)
		}
	}
	mustDo(t, 404, "GET", b+"/cran/crans/src/contrib/Archive/other/hello_0.9.0.tar.gz", "", admin)

	// The remote: index cached, packages fetched once and checked.
	got = string(mustDo(t, 200, "GET", a+"/cran/cran-remote/src/contrib/PACKAGES", "", admin).body)
	if !strings.Contains(got, "Package: remotepkg\nVersion: 1.0-2\nImports: utils\n") || strings.Contains(got, "elsewhere") {
		t.Errorf("remote index = %q", got)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/cran/crans/src/contrib/remotepkg_1.0-2.tar.gz", "", admin); !bytes.Equal(r.body, remotePkg) {
			t.Error("remote package differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream package fetched %d times", hits.Load())
	}
	if r := mustDo(t, 200, "GET", a+"/cran/crans/src/contrib/Archive/remotepkg/remotepkg_0.9.tar.gz", "", admin); !bytes.Equal(r.body, oldPkg) {
		t.Error("archived remote package differs")
	}
	// Not in the index, so not verifiable: cached for the metadata TTL only.
	mustDo(t, 200, "GET", a+"/cran/crans/src/contrib/remotepkg_0.9.tar.gz", "", admin)
	if archiveHits.Load() != 1 {
		t.Errorf("archived package fetched %d times within the TTL", archiveHits.Load())
	}
	mustDo(t, 502, "GET", a+"/cran/cran-remote/src/contrib/badsum_1.0.tar.gz", "", admin) // the MD5 differs
	mustDo(t, 404, "GET", a+"/cran/cran-remote/src/contrib/remotepkg_3.0.tar.gz", "", admin)
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if got := string(mustDo(t, 200, "GET", a+"/cran/cran-remote/src/contrib/PACKAGES", "", admin).body); !strings.Contains(got, "remotepkg") {
		t.Errorf("remote index after a broken upstream index = %q", got)
	}
	broken.Store(false)
	mustDo(t, 200, "GET", a+"/cran/crans/src/contrib/Archive/remotepkg/remotepkg_0.9.tar.gz", "", admin)
	if archiveHits.Load() != 2 {
		t.Errorf("unverified archived package fetched %d times after the TTL, want 2", archiveHits.Load())
	}

	// The virtual repository hides the upstream's versions of the hosted package, also when nested.
	createRepo(t, a, `{"name":"cran-inner","format":"cran","kind":"virtual","virtual":{"members":["cran-remote"]}}`)
	createRepo(t, a, `{"name":"cran-outer","format":"cran","kind":"virtual","virtual":{"members":["cran-local","cran-inner"]}}`)
	for _, v := range []string{"crans", "cran-outer"} {
		got := string(mustDo(t, 200, "GET", b+"/cran/"+v+"/src/contrib/PACKAGES", "", admin).body)
		if !strings.Contains(got, "Package: hello\nVersion: 1.0.0\n") || strings.Contains(got, "Version: 9.0") || !strings.Contains(got, "Package: remotepkg\n") {
			t.Errorf("%s index (the upstream's hello 9.0 must not appear) = %q", v, got)
		}
		mustDo(t, 404, "GET", b+"/cran/"+v+"/src/contrib/hello_9.0.tar.gz", "", admin)
	}
	if got := string(mustDo(t, 200, "GET", b+"/cran/cran-inner/src/contrib/PACKAGES", "", admin).body); !strings.Contains(got, "Version: 9.0") {
		t.Errorf("the upstream's own index = %q", got)
	}

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"crandev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, a, "crandev")}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"cran-dev","repositories":["crans","cran-local","cran-remote"],
		"paths":["src/contrib/remotepkg_*"],"grants":[{"user":"crandev","actions":["read"]}]}`, admin)
	if got := string(mustDo(t, 200, "GET", b+"/cran/crans/src/contrib/PACKAGES", "", dev).body); strings.Contains(got, "hello") || !strings.Contains(got, "remotepkg") {
		t.Errorf("path-limited index = %q", got)
	}
	mustDo(t, 403, "GET", b+"/cran/crans/src/contrib/hello_1.0.0.tar.gz", "", dev)
	mustDo(t, 403, "PUT", b+"/cran/crans/src/contrib/hello_1.0.1.tar.gz", string(src), dev)

	// Delete.
	mustDo(t, 401, "DELETE", a+"/cran/crans/src/contrib/hello_1.0.0.tar.gz", "", nil)
	mustDo(t, 204, "DELETE", a+"/cran/crans/src/contrib/hello_1.0.0.tar.gz", "", admin)
	mustDo(t, 204, "DELETE", a+"/cran/crans/src/contrib/hello_0.9.0.tar.gz", "", admin)
	mustDo(t, 204, "DELETE", a+"/cran/crans/bin/windows/contrib/4.5/hello_1.0.0.zip", "", admin)
	mustDo(t, 404, "DELETE", a+"/cran/crans/src/contrib/hello_1.0.0.tar.gz", "", admin)
	if got := string(mustDo(t, 200, "GET", b+"/cran/crans/src/contrib/PACKAGES", "", admin).body); !strings.Contains(got, "Package: hello\nVersion: 9.0\n") {
		t.Errorf("index after the delete (the upstream's hello no longer hidden) = %q", got)
	}
	mustDo(t, 405, "DELETE", a+"/cran/cran-remote/src/contrib/remotepkg_1.0-2.tar.gz", "", admin)
}
