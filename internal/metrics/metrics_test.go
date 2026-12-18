// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/testutil"
	dto "github.com/prometheus/client_model/go"
)

func TestMiddlewareLabels(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetFormat(r.Context(), "npm")
		SetRepository(r.Context(), "npm-virtual", "virtual")
		SetRepository(r.Context(), "npm-member", "remote") // a member: ignored
		MarkUpstream(r.Context())
		w.WriteHeader(http.StatusCreated)
		_, _ = io.Copy(w, strings.NewReader("hello")) // through ReadFrom
	}))
	before := testutil.ToFloat64(HTTPRequests.WithLabelValues("format", "npm", "npm-virtual", "virtual", "PUT", "201"))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/npm/npm-virtual/pkg", nil))
	if rec.Code != http.StatusCreated || rec.Body.String() != "hello" {
		t.Fatalf("response = %d %q", rec.Code, rec.Body.String())
	}
	if got := testutil.ToFloat64(HTTPRequests.WithLabelValues("format", "npm", "npm-virtual", "virtual", "PUT", "201")); got != before+1 {
		t.Errorf("requests = %v, want %v", got, before+1)
	}
	if got := testutil.ToFloat64(CacheRequests.WithLabelValues("npm", "npm-virtual", "miss")); got != 1 {
		t.Errorf("cache misses = %v", got)
	}
	if got := testutil.ToFloat64(HTTPResponseBytes.WithLabelValues("format", "npm", "virtual")); got != 5 {
		t.Errorf("bytes = %v", got)
	}

	// Methods outside the usual set are folded into OTHER.
	h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest("PROPFIND", "/api/v1/x", nil))
	if got := testutil.ToFloat64(HTTPRequests.WithLabelValues("format", "npm", "npm-virtual", "virtual", "OTHER", "201")); got != 1 {
		t.Errorf("OTHER = %v", got)
	}
}

// The duration histogram carries the method, which the SLO rules use to tell reads from uploads; methods outside the
// usual set are recorded as OTHER.
func TestMiddlewareDurationMethod(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		SetFormat(r.Context(), "cargo")
		SetRepository(r.Context(), "cargo-local", "local")
	}))
	count := func(method string) uint64 {
		t.Helper()
		var m dto.Metric
		if err := HTTPDuration.WithLabelValues("format", "cargo", "local", method).(prometheus.Histogram).Write(&m); err != nil {
			t.Fatal(err)
		}
		return m.GetHistogram().GetSampleCount()
	}
	before := map[string]uint64{}
	for _, m := range []string{"GET", "PUT", "OTHER"} {
		before[m] = count(m)
	}
	for _, m := range []string{http.MethodGet, http.MethodGet, http.MethodPut, "PROPFIND"} {
		h.ServeHTTP(httptest.NewRecorder(), httptest.NewRequest(m, "/cargo/cargo-local/x", nil))
	}
	for m, want := range map[string]uint64{"GET": 2, "PUT": 1, "OTHER": 1} {
		if got := count(m) - before[m]; got != want {
			t.Errorf("duration samples for %s = %d, want %d", m, got, want)
		}
	}
	if got := count("PROPFIND"); got != 0 {
		t.Errorf("duration samples for PROPFIND = %d, want 0 (recorded as OTHER)", got)
	}
}

func TestHandlerOf(t *testing.T) {
	for path, want := range map[string]string{
		"/api/v1/repositories": "api", "/ui/": "portal", "/": "portal", "/healthz": "health", "/readyz": "health",
		"/metrics": "metrics", "/v2/": "other", "/artifactory": "artifactory",
		"/artifactory/api/system/ping": "artifactory", "/artifactoryx": "other",
	} {
		if got := handlerOf(path); got != want {
			t.Errorf("handlerOf(%q) = %q, want %q", path, got, want)
		}
	}
}
