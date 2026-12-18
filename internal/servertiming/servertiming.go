// SPDX-License-Identifier: Apache-2.0

// Package servertiming records how long the phases of a request take (reading and hashing an upload's body,
// fsync, the database transaction) and reports them in a Server-Timing response header (W3C Server Timing), when
// server.serverTiming turns it on. The performance tests use it to show where a slow sample spent its time.
//
// Recording is free when the request carries no Timings: Add and Start do nothing then.
//
// The middleware does not wrap the response writer. Instead it hands the Timings the response's header map, and
// each time a phase ends the Server-Timing header is set again from the phases so far, and once more when the
// handler returns. A header only reaches the client if it is set before the status is written, so an answer carries
// the phases that ended before then (an upload's body, fsync, dirsync and db-* all do), and its "total" is the time
// from the start of the request to the end of the last of them, not to the end of the answer. Phases must end on
// the handler's goroutine, since the header map is not safe for concurrent use.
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
	hdr   http.Header // the response's header, set again as each phase ends; nil outside Middleware's handler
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
	if t.hdr != nil {
		t.hdr.Set("Server-Timing", t.header())
	}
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
	return t.header()
}

// header is Header with t.mu held.
func (t *Timings) header() string {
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

// Middleware records the timings of each request and sets its Server-Timing header from them: as each phase ends,
// and when the handler returns (which counts only if nothing has been written by then).
func Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ctx, t := New(r.Context())
		t.hdr = w.Header() // t is not shared yet
		next.ServeHTTP(w, r.WithContext(ctx))
		t.mu.Lock()
		defer t.mu.Unlock()
		t.hdr.Set("Server-Timing", t.header())
		t.hdr = nil // a phase that ends later, on work the request started, no longer touches the header
	})
}
