// SPDX-License-Identifier: Apache-2.0

package portal

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
