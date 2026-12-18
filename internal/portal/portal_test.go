// SPDX-License-Identifier: Apache-2.0

package portal

import (
	"bytes"
	"compress/gzip"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"testing"
	"testing/fstest"
)

func TestPortalRoutes(t *testing.T) {
	mux := http.NewServeMux()
	Register(mux)
	get := func(path string) *httptest.ResponseRecorder {
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, httptest.NewRequest(http.MethodGet, path, nil))
		return w
	}
	if w := get("/"); w.Code != http.StatusFound || w.Header().Get("Location") != Prefix {
		t.Errorf("/ = %d %s", w.Code, w.Header().Get("Location"))
	}
	if w := get("/ui"); w.Code != http.StatusMovedPermanently {
		t.Errorf("/ui = %d", w.Code)
	}
	for _, p := range []string{"/ui/", "/ui/repositories/libs", "/ui/system/audit", "/ui/repositories/libs.release",
		"/ui/users/first.last", "/ui/users/owner@example.com", "/ui/repositories/libs/artifact?path=a/b.tgz"} {
		w := get(p)
		if w.Code != http.StatusOK || !strings.Contains(w.Body.String(), "<html") ||
			!strings.Contains(w.Header().Get("Content-Security-Policy"), "frame-ancestors 'none'") ||
			w.Header().Get("Cache-Control") != "no-cache" {
			t.Errorf("%s = %d %v", p, w.Code, w.Header())
		}
	}
	for _, p := range []string{"/ui/assets/missing.js", "/ui/missing.png"} {
		if w := get(p); w.Code != http.StatusNotFound {
			t.Errorf("%s = %d", p, w.Code)
		}
	}
	// The ETag comes from the content, so a revalidation is answered the same by every node of a release.
	w := get("/ui/")
	tag := w.Header().Get("ETag")
	if tag == "" || w.Header().Get("Last-Modified") != "" {
		t.Fatalf("validators = %v", w.Header())
	}
	r := httptest.NewRequest(http.MethodGet, "/ui/users", nil)
	r.Header.Set("If-None-Match", tag)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusNotModified {
		t.Errorf("revalidation = %d", w.Code)
	}
	r.Header.Set("If-None-Match", `"other"`)
	w = httptest.NewRecorder()
	mux.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Errorf("revalidation with another tag = %d", w.Code)
	}
}

func TestPortalGzip(t *testing.T) {
	script := []byte(strings.Repeat("export const portal = 'stashyard';\n", 200))
	files := fstest.MapFS{
		"index.html":           {Data: []byte("<!doctype html><html></html>")},
		"assets/index-abc.js":  {Data: script},
		"assets/logo-abc.png":  {Data: bytes.Repeat([]byte{0}, 4096)},
		"assets/small-abc.css": {Data: []byte("body{margin:0}")},
	}
	mux := http.NewServeMux()
	mux.Handle("GET /ui/{path...}", handler(files))
	get := func(path, accept string) *httptest.ResponseRecorder {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		if accept != "" {
			r.Header.Set("Accept-Encoding", accept)
		}
		w := httptest.NewRecorder()
		mux.ServeHTTP(w, r)
		return w
	}

	gz := get("/ui/assets/index-abc.js", "gzip, deflate, br, zstd")
	if gz.Code != http.StatusOK || gz.Header().Get("Content-Encoding") != "gzip" ||
		gz.Header().Get("Vary") != "Accept-Encoding" || gz.Body.Len() >= len(script)/2 {
		t.Fatalf("gzip = %d %v, %d bytes", gz.Code, gz.Header(), gz.Body.Len())
	}
	zr, err := gzip.NewReader(bytes.NewReader(gz.Body.Bytes()))
	if err != nil {
		t.Fatal(err)
	}
	if body, err := io.ReadAll(zr); err != nil || !bytes.Equal(body, script) {
		t.Fatalf("gunzipped = %d bytes, %v", len(body), err)
	}
	if ct := gz.Header().Get("Content-Type"); !strings.HasPrefix(ct, "text/javascript") {
		t.Errorf("Content-Type = %q", ct)
	}

	plain := get("/ui/assets/index-abc.js", "")
	if plain.Header().Get("Content-Encoding") != "" || !bytes.Equal(plain.Body.Bytes(), script) ||
		plain.Header().Get("Vary") != "Accept-Encoding" {
		t.Fatalf("identity = %v, %d bytes", plain.Header(), plain.Body.Len())
	}
	// Two representations, two validators: a cache never serves one for the other.
	if gz.Header().Get("ETag") == plain.Header().Get("ETag") {
		t.Errorf("gzip and identity share ETag %s", gz.Header().Get("ETag"))
	}
	// The gzip copy's length is known, so it is sent (ServeContent leaves it out once Content-Encoding is set).
	if cl := gz.Header().Get("Content-Length"); cl != strconv.Itoa(gz.Body.Len()) {
		t.Errorf("gzip Content-Length = %q, body %d bytes", cl, gz.Body.Len())
	}
	head := httptest.NewRequest(http.MethodHead, "/ui/assets/index-abc.js", nil)
	head.Header.Set("Accept-Encoding", "gzip")
	hw := httptest.NewRecorder()
	mux.ServeHTTP(hw, head)
	if hw.Code != http.StatusOK || hw.Header().Get("Content-Encoding") != "gzip" ||
		hw.Header().Get("Content-Length") != strconv.Itoa(gz.Body.Len()) || hw.Body.Len() != 0 {
		t.Errorf("HEAD = %d %v, %d bytes", hw.Code, hw.Header(), hw.Body.Len())
	}
	// A range of the gzip copy is a range of its bytes, with its own length.
	rr := httptest.NewRequest(http.MethodGet, "/ui/assets/index-abc.js", nil)
	rr.Header.Set("Accept-Encoding", "gzip")
	rr.Header.Set("Range", "bytes=0-9")
	rw := httptest.NewRecorder()
	mux.ServeHTTP(rw, rr)
	if rw.Code != http.StatusPartialContent || rw.Header().Get("Content-Length") != "10" ||
		!bytes.Equal(rw.Body.Bytes(), gz.Body.Bytes()[:10]) {
		t.Errorf("range = %d %v, %d bytes", rw.Code, rw.Header(), rw.Body.Len())
	}
	// A revalidation of the gzip copy is a 304 without a length.
	nm := httptest.NewRequest(http.MethodGet, "/ui/assets/index-abc.js", nil)
	nm.Header.Set("Accept-Encoding", "gzip")
	nm.Header.Set("If-None-Match", gz.Header().Get("ETag"))
	nw := httptest.NewRecorder()
	mux.ServeHTTP(nw, nm)
	if nw.Code != http.StatusNotModified || nw.Header().Get("Content-Length") != "" {
		t.Errorf("revalidation = %d %v", nw.Code, nw.Header())
	}
	if w := get("/ui/assets/index-abc.js", "gzip;q=0, *"); w.Header().Get("Content-Encoding") != "" {
		t.Errorf("gzip;q=0 was gzipped")
	}
	// Binary formats and tiny files are sent as they are.
	for _, p := range []string{"/ui/assets/logo-abc.png", "/ui/assets/small-abc.css", "/ui/"} {
		if w := get(p, "gzip"); w.Code != http.StatusOK || w.Header().Get("Content-Encoding") != "" ||
			w.Header().Get("Vary") != "" {
			t.Errorf("%s = %d %v", p, w.Code, w.Header())
		}
	}
}

func TestAcceptsGzip(t *testing.T) {
	for _, c := range []struct {
		values []string
		want   bool
	}{
		{nil, false},
		{[]string{""}, false},
		{[]string{"gzip"}, true},
		{[]string{"br, GZIP;q=0.5"}, true},
		{[]string{"deflate", "x-gzip"}, true},
		{[]string{"gzip;q=0"}, false},
		{[]string{"gzip; q=0.0, *"}, false},
		{[]string{"*"}, true},
		{[]string{"*;q=0"}, false},
		{[]string{"br, zstd"}, false},
		{[]string{"identity"}, false},
	} {
		if got := acceptsGzip(c.values); got != c.want {
			t.Errorf("acceptsGzip(%q) = %v, want %v", c.values, got, c.want)
		}
	}
}
