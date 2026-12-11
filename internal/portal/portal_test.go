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
	for _, p := range []string{"/ui/", "/ui/repositories/libs", "/ui/system/audit"} {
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
}
