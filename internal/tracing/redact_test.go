// SPDX-License-Identifier: Apache-2.0

package tracing

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"
)

// TestSpansHaveNoQuery: neither server nor client spans record a URL's query string or user info, while the
// handler and the upstream still get them.
func TestSpansHaveNoQuery(t *testing.T) {
	rec := tracetest.NewSpanRecorder()
	tp := sdktrace.NewTracerProvider(sdktrace.WithSpanProcessor(rec))
	defer func() { _ = tp.Shutdown(t.Context()) }()

	var upstreamQuery string
	up := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		upstreamQuery = r.URL.RawQuery
	}))
	defer up.Close()
	client := &http.Client{Transport: Transport(http.DefaultTransport, otelhttp.WithTracerProvider(tp))}

	var handlerQuery, handlerURI string
	h := Handler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		handlerQuery, handlerURI = r.URL.Query().Get("token"), r.RequestURI
		res, err := client.Get(strings.Replace(up.URL, "http://", "http://reader:upstream-pw@", 1) +
			"/blob?X-Amz-Signature=upstream-secret")
		if err != nil {
			t.Error(err)
			return
		}
		_, _ = io.Copy(io.Discard, res.Body)
		_ = res.Body.Close()
	}), otelhttp.WithTracerProvider(tp))
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL + "/gitlfs/lfs/objects/abc?token=client-secret")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()

	if handlerQuery != "client-secret" || handlerURI != "/gitlfs/lfs/objects/abc?token=client-secret" {
		t.Errorf("handler got token %q, URI %q", handlerQuery, handlerURI)
	}
	if upstreamQuery != "X-Amz-Signature=upstream-secret" {
		t.Errorf("upstream got query %q", upstreamQuery)
	}
	spans := rec.Ended()
	if len(spans) != 2 {
		t.Fatalf("%d spans, want a server and a client span", len(spans))
	}
	for _, s := range spans {
		for _, a := range s.Attributes() {
			v := a.Value.String()
			if strings.Contains(v, "secret") || strings.Contains(v, "upstream-pw") || strings.Contains(v, "?") {
				t.Errorf("span %q attribute %s = %q", s.Name(), a.Key, v)
			}
		}
	}
}
