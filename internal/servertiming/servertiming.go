// SPDX-License-Identifier: Apache-2.0

// Package servertiming records how long the phases of a request take (reading and hashing an upload's body,
// fsync, the database transaction) and reports them in a Server-Timing response header (W3C Server Timing), when
// server.serverTiming turns it on. The performance tests use it to show where a slow sample spent its time.
//
// Recording is free when the request carries no Timings: Add and Start do nothing then.
//
// The response writer it wraps keeps http.Flusher and Unwrap but deliberately not io.ReaderFrom, so a file
// download through it is copied in user space rather than with sendfile. That costs a little CPU on the nodes that
// turn the header on (by default none; in CI only the performance node).
package servertiming

import (
	"context"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Timings are a request's phases, in the order first recorded; a phase recorded more than once adds up.
type Timings struct {
	start time.Time
	mu    sync.Mutex
	names []string
	durs  map[string]time.Duration
	count map[string]int
}

type key struct{}

// New returns ctx carrying new Timings, which start now.
func New(ctx context.Context) (context.Context, *Timings) {
	t := &Timings{start: time.Now(), durs: map[string]time.Duration{}, count: map[string]int{}}
	return context.WithValue(ctx, key{}, t), t
}

// Add records d for the phase name of the request ctx belongs to, if its timings are recorded.
func Add(ctx context.Context, name string, d time.Duration) {
	t, _ := ctx.Value(key{}).(*Timings)
	if t == nil {
		return
	}
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, ok := t.durs[name]; !ok {
		t.names = append(t.names, name)
	}
	t.durs[name] += d
	t.count[name]++
}

// Start starts the phase name and returns the function that ends it: defer servertiming.Start(ctx, "fsync")().
func Start(ctx context.Context, name string) func() {
	if ctx.Value(key{}) == nil {
		return func() {}
	}
	t0 := time.Now()
	return func() { Add(ctx, name, time.Since(t0)) }
}

// Header is the Server-Timing value: each phase with its duration in milliseconds (and how many times it ran, if
// more than once), then "total", the time since the request started.
func (t *Timings) Header() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	parts := make([]string, 0, len(t.names)+1)
	for _, n := range t.names {
		p := fmt.Sprintf("%s;dur=%.2f", n, float64(t.durs[n])/float64(time.Millisecond))
		if c := t.count[n]; c > 1 {
			p += fmt.Sprintf(`;desc="%dx"`, c)
		}
		parts = append(parts, p)
	}
	parts = append(parts, fmt.Sprintf("total;dur=%.2f", float64(time.Since(t.start))/float64(time.Millisecond)))
	return strings.Join(parts, ", ")
}

// Middleware records the timings of each request and sends them in a Server-Timing header with its response.
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, t := New(r.Context())
		next.ServeHTTP(&writer{ResponseWriter: w, t: t}, r.WithContext(ctx))
	})
}

// writer adds the Server-Timing header when the response's header is written: the phases recorded until then.
type writer struct {
	http.ResponseWriter
	t     *Timings
	wrote bool
}

func (w *writer) WriteHeader(code int) {
	if !w.wrote {
		w.wrote = true
		w.Header().Set("Server-Timing", w.t.Header())
	}
	w.ResponseWriter.WriteHeader(code)
}

func (w *writer) Write(b []byte) (int, error) {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	return w.ResponseWriter.Write(b)
}

// Flush keeps the underlying writer's http.Flusher, for handlers that check for it with a type assertion.
func (w *writer) Flush() {
	if !w.wrote {
		w.WriteHeader(http.StatusOK)
	}
	_ = http.NewResponseController(w.ResponseWriter).Flush()
}

// Unwrap lets http.ResponseController reach the underlying writer (Flush, Hijack, deadlines).
func (w *writer) Unwrap() http.ResponseWriter { return w.ResponseWriter }
