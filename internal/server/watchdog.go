// SPDX-License-Identifier: Apache-2.0

package server

import (
	"io"
	"net/http"
	"time"

	"github.com/felixge/httpsnoop"
)

// Hardening: a request's body and response may take as long as they need, so that uploads and downloads of any size
// work, but only while data moves. A client that, while the server waits on it, moves fewer than minBytes in stall
// (it stops reading the response, or sends its body a few bytes at a time) has its connection's deadline pass, and
// the read or write fails. Time the server spends on its own work between reads and writes does not count.

// writeChunk is the most a single write to the client may carry: each one must finish within what is left of the
// stall window, so a client reading at the minimum rate still gets every chunk through.
const writeChunk = 32 << 10

// window tracks one direction of a request's transfer: the time spent waiting on the client and the bytes moved
// since the deadline was last pushed back.
type window struct {
	set     func(time.Time) error
	stall   time.Duration
	min     int64
	blocked time.Duration
	moved   int64
}

// begin sets the deadline for an operation starting now and returns its start.
func (w *window) begin() time.Time {
	now := time.Now()
	_ = w.set(now.Add(w.stall - w.blocked)) // fails only once hijacked, when it no longer matters
	return now
}

// end records an operation that moved n bytes; past min, a new window starts.
func (w *window) end(start time.Time, n int64) {
	w.blocked += time.Since(start)
	if w.moved += n; w.moved >= w.min {
		w.blocked, w.moved = 0, 0
	}
}

// watchdog wraps h so that each request's reads and writes are bounded as above. stall <= 0 turns it off.
func watchdog(h http.Handler, stall time.Duration, minBytes int64) http.Handler {
	if stall <= 0 {
		return h
	}
	minBytes = max(minBytes, 1)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		rc := http.NewResponseController(w)
		wr := &window{set: rc.SetWriteDeadline, stall: stall, min: minBytes}
		rd := &window{set: rc.SetReadDeadline, stall: stall, min: minBytes}
		// Each window is used by one direction only: the body may be read while the response is written, from
		// another goroutine, but neither direction is used from two at once.
		orig := w
		write := func(next func([]byte) (int, error), b []byte) (int, error) {
			total := 0
			for len(b) > 0 {
				chunk := b[:min(len(b), writeChunk)]
				start := wr.begin()
				n, err := next(chunk)
				wr.end(start, int64(n))
				total += n
				if err != nil {
					return total, err
				}
				b = b[n:]
			}
			return total, nil
		}
		w = httpsnoop.Wrap(w, httpsnoop.Hooks{
			Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
				return func(b []byte) (int, error) { return write(next, b) }
			},
			// Through Write, in chunks: a single sendfile could not be bounded. Files are still copied without a
			// buffer per request beyond io.Copy's.
			ReadFrom: func(httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
				return func(src io.Reader) (int64, error) {
					return io.Copy(writerFunc(func(b []byte) (int, error) { return write(orig.Write, b) }), src)
				}
			},
			Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
				return func() {
					start := wr.begin()
					next()
					wr.end(start, 0)
				}
			},
		})
		if r.Body != nil && r.Body != http.NoBody {
			r.Body = &watchedBody{ReadCloser: r.Body, win: rd}
		}
		h.ServeHTTP(w, r)
		// The rest of a buffered response, sent after the handler, gets a window of its own. Read deadlines are
		// left alone from here: net/http reads the connection on its own then, to see a client go away.
		_ = rc.SetWriteDeadline(time.Now().Add(stall))
	})
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

type watchedBody struct {
	io.ReadCloser
	win *window
	// done is set once the body has returned an error or io.EOF. No deadline is set after that: net/http then reads
	// the connection in the background to notice a client going away, and a deadline left to pass there would
	// cancel the request while the handler still works.
	done bool
}

func (b *watchedBody) Read(p []byte) (int, error) {
	if b.done {
		return b.ReadCloser.Read(p)
	}
	start := b.win.begin()
	n, err := b.ReadCloser.Read(p)
	b.win.end(start, int64(n))
	if err != nil {
		b.done = true
		_ = b.win.set(time.Time{}) // the body is read: no deadline on the connection's reads any more
	}
	return n, err
}
