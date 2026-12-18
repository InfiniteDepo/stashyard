// SPDX-License-Identifier: Apache-2.0

package servertiming

import (
	"context"
	"net/http"
	"net/http/httptest"
	"regexp"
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

	// The header the client gets has the phases that ended before the status was written, and total is when the
	// last of them ended; a phase ending later does not reach the client.
	h = Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		Add(r.Context(), "body", time.Millisecond)
		defer Start(r.Context(), "late")()
		_, _ = w.Write([]byte("ok"))
	}))
	srv := httptest.NewServer(h)
	defer srv.Close()
	res, err := http.Get(srv.URL)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if got := res.Header.Get("Server-Timing"); !regexp.MustCompile(`^body;dur=1\.00, total;dur=[0-9.]+$`).MatchString(got) {
		t.Errorf("Server-Timing %q: want body and the total, not the late phase", got)
	}

	// With no phase and nothing written, the handler's return still sets the total.
	h = Middleware(http.HandlerFunc(func(http.ResponseWriter, *http.Request) {}))
	rec = httptest.NewRecorder()
	h.ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
	if got := rec.Header().Get("Server-Timing"); !regexp.MustCompile(`^total;dur=`).MatchString(got) {
		t.Errorf("Server-Timing %q: want the total", got)
	}
}

// TestOff: without Timings in the context, recording does nothing.
func TestOff(t *testing.T) {
	ctx := context.Background()
	Add(ctx, "x", time.Second)
	Start(ctx, "y")()
}

// TestWriterNotWrapped: the handler gets the server's own response writer, so everything it offers (Flush,
// io.ReaderFrom for sendfile, Hijack) is there.
func TestWriterNotWrapped(t *testing.T) {
	rec := httptest.NewRecorder()
	Middleware(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if w != http.ResponseWriter(rec) {
			t.Errorf("the handler got %T, not the server's writer", w)
		}
	})).ServeHTTP(rec, httptest.NewRequest(http.MethodGet, "/x", nil))
}
