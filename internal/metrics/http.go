// SPDX-License-Identifier: Apache-2.0

package metrics

import (
	"context"
	"io"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Request carries the labels of one HTTP request, filled in as the request is routed and served.
type Request struct {
	mu         sync.Mutex
	handler    string
	format     string
	repository string
	kind       string
	upstream   bool
}

type requestKey struct{}

// requestOf returns the request's label holder, or nil outside an instrumented request.
func requestOf(ctx context.Context) *Request {
	r, _ := ctx.Value(requestKey{}).(*Request)
	return r
}

// SetFormat records that the request is served by a package format.
func SetFormat(ctx context.Context, format string) {
	if r := requestOf(ctx); r != nil {
		r.mu.Lock()
		r.handler, r.format = "format", format
		r.mu.Unlock()
	}
}

// SetRepository records the repository a request addresses. Only the first call counts: a virtual repository is
// looked up before its members.
func SetRepository(ctx context.Context, name, kind string) {
	if r := requestOf(ctx); r != nil {
		r.mu.Lock()
		if r.repository == "" {
			r.repository, r.kind = name, kind
		}
		r.mu.Unlock()
	}
}

// WithoutRequest returns ctx detached from its request's labels, for lookups that are not the repository the
// request addresses (listing every repository).
func WithoutRequest(ctx context.Context) context.Context {
	if requestOf(ctx) == nil {
		return ctx
	}
	return context.WithValue(ctx, requestKey{}, (*Request)(nil))
}

// MarkUpstream records that answering the request involved an upstream (a cache miss).
func MarkUpstream(ctx context.Context) {
	if r := requestOf(ctx); r != nil {
		r.mu.Lock()
		r.upstream = true
		r.mu.Unlock()
	}
}

// handlerOf names the part of the server a path belongs to, before a format claims it.
func handlerOf(path string) string {
	switch {
	case strings.HasPrefix(path, "/api/"):
		return "api"
	case path == "/ui" || strings.HasPrefix(path, "/ui/") || path == "/":
		return "portal"
	case path == "/healthz" || path == "/readyz":
		return "health"
	case path == "/metrics":
		return "metrics"
	}
	return "other"
}

// Middleware counts and times every request.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		req := &Request{handler: handlerOf(r.URL.Path)}
		rw := &responseWriter{ResponseWriter: w}
		HTTPInFlight.Inc()
		defer func() {
			HTTPInFlight.Dec()
			code := rw.code
			if code == 0 {
				code = http.StatusOK
			}
			req.mu.Lock()
			handler, format, repository, kind, upstream := req.handler, req.format, req.repository, req.kind, req.upstream
			req.mu.Unlock()
			HTTPRequests.WithLabelValues(handler, format, repository, kind, method(r.Method), strconv.Itoa(code)).Inc()
			HTTPDuration.WithLabelValues(handler, format, kind).Observe(time.Since(start).Seconds())
			HTTPResponseBytes.WithLabelValues(handler, format, kind).Add(float64(rw.bytes))
			if (kind == "remote" || kind == "virtual") && (code < 300 || code == http.StatusNotModified) {
				result := "hit"
				if upstream {
					result = "miss"
				}
				CacheRequests.WithLabelValues(format, repository, result).Inc()
			}
		}()
		next.ServeHTTP(rw, r.WithContext(context.WithValue(r.Context(), requestKey{}, req)))
	})
}

// method bounds the method label to the methods clients use.
func method(m string) string {
	switch m {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPost, http.MethodPatch, http.MethodDelete,
		http.MethodOptions:
		return m
	}
	return "OTHER"
}

// responseWriter records the status code and body size. It keeps the underlying writer's ReadFrom (sendfile for
// files on disk) and exposes it to http.ResponseController through Unwrap.
type responseWriter struct {
	http.ResponseWriter
	code  int
	bytes int64
}

func (w *responseWriter) WriteHeader(code int) {
	if w.code == 0 && code >= 200 {
		w.code = code
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *responseWriter) Write(b []byte) (int, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	n, err := w.ResponseWriter.Write(b)
	w.bytes += int64(n)
	return n, err
}

func (w *responseWriter) ReadFrom(r io.Reader) (int64, error) {
	if w.code == 0 {
		w.code = http.StatusOK
	}
	var n int64
	var err error
	if rf, ok := w.ResponseWriter.(io.ReaderFrom); ok {
		n, err = rf.ReadFrom(r)
	} else {
		n, err = io.Copy(struct{ io.Writer }{w.ResponseWriter}, r)
	}
	w.bytes += n
	return n, err
}

func (w *responseWriter) Flush() {
	if f, ok := w.ResponseWriter.(http.Flusher); ok {
		f.Flush()
	}
}

func (w *responseWriter) Unwrap() http.ResponseWriter { return w.ResponseWriter }
