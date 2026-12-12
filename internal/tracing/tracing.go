// SPDX-License-Identifier: Apache-2.0

// Package tracing sets up optional OpenTelemetry tracing over OTLP/HTTP. It is off unless an OTLP endpoint is
// configured with the standard OTEL_EXPORTER_OTLP_ENDPOINT or OTEL_EXPORTER_OTLP_TRACES_ENDPOINT variable; the
// SDK honours the other OTEL_* variables (headers, sampler, service name, resource attributes).
package tracing

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
	"strings"

	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
)

// LookupEnv matches os.LookupEnv.
type LookupEnv func(key string) (string, bool)

// Enabled reports whether the environment asks for traces.
func Enabled(lookup LookupEnv) bool {
	if v, _ := lookup("OTEL_SDK_DISABLED"); strings.EqualFold(v, "true") {
		return false
	}
	if v, _ := lookup("OTEL_TRACES_EXPORTER"); strings.EqualFold(v, "none") {
		return false
	}
	for _, k := range []string{"OTEL_EXPORTER_OTLP_ENDPOINT", "OTEL_EXPORTER_OTLP_TRACES_ENDPOINT"} {
		if v, _ := lookup(k); v != "" {
			return true
		}
	}
	return false
}

// Setup installs the global tracer provider and propagator, and returns a function that flushes and stops it.
// Call it only when Enabled.
func Setup(ctx context.Context, nodeID string, log *slog.Logger) (func(context.Context) error, error) {
	exp, err := otlptracehttp.New(ctx)
	if err != nil {
		return nil, err
	}
	// Attributes from OTEL_SERVICE_NAME and OTEL_RESOURCE_ATTRIBUTES override these defaults.
	res, err := resource.New(ctx,
		resource.WithAttributes(
			attribute.String("service.name", "stashyard"),
			attribute.String("service.version", buildinfo.Version),
			attribute.String("service.instance.id", nodeID)),
		resource.WithTelemetrySDK(),
		resource.WithFromEnv())
	if err != nil {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(sdktrace.WithBatcher(exp), sdktrace.WithResource(res))
	otel.SetTracerProvider(tp)
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { log.Warn("opentelemetry", "err", err) }))
	log.Info("exporting OpenTelemetry traces over OTLP/HTTP")
	return tp.Shutdown, nil
}

// Handler wraps the server's root handler with a span per request, continuing a trace the client started. Spans
// are named by method only: paths carry package names and digests, which would make span names unbounded. The
// span never sees the query string or user info: they can carry credentials (Git LFS and Hugging Face action URLs
// with ?token=, presigned URLs), and they are restored before the request reaches h.
func Handler(h http.Handler, opts ...otelhttp.Option) http.Handler {
	opts = append([]otelhttp.Option{
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method }),
		otelhttp.WithFilter(func(r *http.Request) bool {
			return r.URL.Path != "/healthz" && r.URL.Path != "/readyz" && r.URL.Path != "/metrics"
		}),
	}, opts...)
	traced := otelhttp.NewHandler(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h.ServeHTTP(w, restore(r))
	}), "stashyard", opts...)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { traced.ServeHTTP(w, redact(r)) })
}

// Transport wraps an upstream HTTP transport with client spans. It sends no trace context headers: upstreams are
// usually third parties, which have no use for this server's trace IDs. Like Handler, spans never see the query
// string (signed URLs, tokens) or user info of the URL; the upstream still gets the full URL.
func Transport(rt http.RoundTripper, opts ...otelhttp.Option) http.RoundTripper {
	opts = append([]otelhttp.Option{
		otelhttp.WithPropagators(propagation.NewCompositeTextMapPropagator()),
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return "upstream " + r.Method }),
	}, opts...)
	traced := otelhttp.NewTransport(roundTripper(func(r *http.Request) (*http.Response, error) {
		return rt.RoundTrip(restore(r))
	}), opts...)
	return roundTripper(func(r *http.Request) (*http.Response, error) { return traced.RoundTrip(redact(r)) })
}

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

// original is the URL of a request before redact.
type original struct {
	url        *url.URL
	requestURI string
}

type originalKey struct{}

// redact returns a shallow copy of r without query string and user info, remembering the original in its context.
func redact(r *http.Request) *http.Request {
	if r.URL.RawQuery == "" && !r.URL.ForceQuery && r.URL.User == nil {
		return r
	}
	u := *r.URL
	u.RawQuery, u.ForceQuery, u.User = "", false, nil
	c := r.WithContext(context.WithValue(r.Context(), originalKey{}, original{url: r.URL, requestURI: r.RequestURI}))
	c.URL = &u
	if c.RequestURI != "" {
		c.RequestURI = u.RequestURI()
	}
	return c
}

// restore undoes redact.
func restore(r *http.Request) *http.Request {
	o, ok := r.Context().Value(originalKey{}).(original)
	if !ok {
		return r
	}
	c := r.WithContext(r.Context())
	c.URL, c.RequestURI = o.url, o.requestURI
	return c
}
