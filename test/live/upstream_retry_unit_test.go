// SPDX-License-Identifier: Apache-2.0

package live

import (
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// retrierFor returns a retrier whose waits are recorded instead of slept, and its retry log.
func retrierFor(t *testing.T, srv *httptest.Server) (upstreamRetrier, *[]time.Duration, *[]string) {
	t.Helper()
	var waits []time.Duration
	var logs []string
	r := upstreamRetrier{
		client: srv.Client(),
		logf: func(format string, args ...any) {
			t.Logf(format, args...)
			logs = append(logs, format)
		},
		sleep: func(d time.Duration) { waits = append(waits, d) },
		base:  10 * time.Millisecond,
	}
	return r, &waits, &logs
}

func get(t *testing.T, r upstreamRetrier, u string) (int, string) {
	t.Helper()
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	return res.StatusCode, string(b)
}

func TestUpstreamRetry429RetryAfter(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			w.Header().Set("Retry-After", "2")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	r, waits, logs := retrierFor(t, srv)
	if code, body := get(t, r, srv.URL); code != 200 || body != "ok" {
		t.Fatalf("got %d %q, want 200 ok", code, body)
	}
	if n.Load() != 2 || len(*waits) != 1 || (*waits)[0] != 2*time.Second || len(*logs) != 1 {
		t.Fatalf("requests %d, waits %v, logs %d; want 2 requests, one 2s wait (Retry-After) and one log line",
			n.Load(), *waits, len(*logs))
	}
}

func TestUpstreamRetryGivesUp(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusServiceUnavailable)
	}))
	defer srv.Close()
	r, waits, _ := retrierFor(t, srv)
	if code, _ := get(t, r, srv.URL); code != http.StatusServiceUnavailable {
		t.Fatalf("got %d, want the last 503", code)
	}
	if n.Load() != 1+upstreamRetries || len(*waits) != upstreamRetries {
		t.Fatalf("requests %d, waits %v; want %d requests", n.Load(), *waits, 1+upstreamRetries)
	}
	for i, w := range *waits {
		lo := r.base << i
		if w < lo || w > lo+lo/2 {
			t.Errorf("wait %d is %v, want %v plus up to half again of jitter", i, w, lo)
		}
	}
}

func TestUpstreamRetryNotFoundNotRetried(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()
	r, waits, _ := retrierFor(t, srv)
	if code, _ := get(t, r, srv.URL); code != http.StatusNotFound || n.Load() != 1 || len(*waits) != 0 {
		t.Fatalf("got %d after %d requests and waits %v, want one 404", code, n.Load(), *waits)
	}
}

func TestUpstreamRetryReplaysBody(t *testing.T) {
	var bodies []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		b, _ := io.ReadAll(req.Body)
		bodies = append(bodies, string(b))
		if len(bodies) < 3 {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		_, _ = w.Write(b)
	}))
	defer srv.Close()
	r, _, _ := retrierFor(t, srv)
	req, err := http.NewRequest(http.MethodPost, srv.URL, strings.NewReader(`{"objects":[]}`))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = res.Body.Close() }()
	b, _ := io.ReadAll(res.Body)
	if res.StatusCode != http.StatusOK || string(b) != `{"objects":[]}` || len(bodies) != 3 {
		t.Fatalf("got %d %q, bodies %q; want the body sent whole three times", res.StatusCode, b, bodies)
	}
	for _, s := range bodies {
		if s != `{"objects":[]}` {
			t.Errorf("attempt sent body %q", s)
		}
	}
}

func TestUpstreamRetryUnreplayableBody(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		n.Add(1)
		w.WriteHeader(http.StatusBadGateway)
	}))
	defer srv.Close()
	r, _, _ := retrierFor(t, srv)
	req, err := http.NewRequest(http.MethodPost, srv.URL, io.MultiReader(strings.NewReader("x")))
	if err != nil {
		t.Fatal(err)
	}
	res, err := r.do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusBadGateway || n.Load() != 1 {
		t.Fatalf("got %d after %d requests, want one 502: a body that cannot be replayed is not retried", res.StatusCode, n.Load())
	}
}

func TestUpstreamRetryConnectionReset(t *testing.T) {
	var n atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if n.Add(1) == 1 {
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close() // no response: the client sees the connection drop
			}
			return
		}
		_, _ = io.WriteString(w, "ok")
	}))
	defer srv.Close()
	r, waits, _ := retrierFor(t, srv)
	if code, body := get(t, r, srv.URL); code != 200 || body != "ok" || len(*waits) != 1 {
		t.Fatalf("got %d %q with waits %v, want 200 ok after one retry", code, body, *waits)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	r := upstreamRetrier{now: func() time.Time { return now }}
	for _, c := range []struct {
		in   string
		want time.Duration
		ok   bool
	}{
		{"", 0, false},
		{"5", 5 * time.Second, true},
		{"3600", maxRetryAfter, true},
		{"-1", 0, true},
		{now.Add(7 * time.Second).Format(http.TimeFormat), 7 * time.Second, true},
		{now.Add(time.Hour).Format(http.TimeFormat), maxRetryAfter, true},
		{now.Add(-time.Hour).Format(http.TimeFormat), 0, true},
		{"soon", 0, false},
	} {
		if got, ok := r.retryAfter(c.in); got != c.want || ok != c.ok {
			t.Errorf("Retry-After %q: %v %v, want %v %v", c.in, got, ok, c.want, c.ok)
		}
	}
}
