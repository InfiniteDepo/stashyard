// SPDX-License-Identifier: Apache-2.0

package servertiming

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strings"
	"testing"
	"time"
)

// TestMiddleware: the phases a handler records are in the Server-Timing header of its answer, in the order first
// recorded, a phase recorded twice once with its total and count, then the total.
func TestMiddleware(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Add(r.Context(), "body", 2*time.Millisecond)
		Add(r.Context(), "fsync", time.Millisecond)
		Add(r.Context(), "fsync", 500*time.Microsecond)
		w.WriteHeader(http.StatusCreated)
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodPut, "/x", nil))
	got := rec.Header().Get("Server-Timing")
	if !regexp.MustCompile(`^body;dur=2\.00, fsync;dur=1\.50;desc="2x", total;dur=[0-9.]+$`).MatchString(got) || rec.Code != http.StatusCreated {
		t.Errorf("Server-Timing %q, status %d", got, rec.Code)
	}

	// Written by Write alone, the header is still set.
	h = Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer Start(r.Context(), "work")()
		_, _ = w.Write([]byte("ok"))
	}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if got := rec.Header().Get("Server-Timing"); !regexp.MustCompile(`^total;dur=`).MatchString(got) {
		t.Errorf("Server-Timing %q: want the total (work ends after the header is written)", got)
	}
}

// TestOff: without Timings in the context, recording does nothing.
func TestOff(t *testing.T) {
	ctx := context.Background()
	Add(ctx, "x", time.Second)
	Start(ctx, "y")()
}

// TestWriterKeepsInterfaces: the wrapper keeps http.Flusher (not io.ReaderFrom) and writes the header first.
func TestWriterKeepsInterfaces(t *testing.T) {
	h := Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if _, ok := w.(http.Flusher); !ok {
			t.Error("no http.Flusher")
		}
		if _, ok := w.(io.ReaderFrom); ok {
			t.Error("io.ReaderFrom: the wrapper should not offer it")
		}
		if n, err := io.Copy(w, strings.NewReader("body")); n != 4 || err != nil {
			t.Errorf("io.Copy: %d, %v", n, err)
		}
		w.(http.Flusher).Flush()
	}))
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if rec.Body.String() != "body" || rec.Header().Get("Server-Timing") == "" || !rec.Flushed {
		t.Errorf("body %q, Server-Timing %q, flushed %v", rec.Body.String(), rec.Header().Get("Server-Timing"), rec.Flushed)
	}
}
