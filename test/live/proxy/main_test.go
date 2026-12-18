// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"
)

// TestShield: with the shield on, a GET the upstream answers 429 is retried after its Retry-After until it is
// answered, and counted; with it off, the 429 is passed on as it came, after one attempt.
func TestShield(t *testing.T) {
	var asked atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if asked.Add(1) == 1 {
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer up.Close()
	p := &proxy{}
	st := &shieldTransport{p: p, rt: http.DefaultTransport}
	get := func() (int, int) {
		n := new(int)
		req, _ := http.NewRequestWithContext(context.WithValue(context.Background(), shieldedKey{}, n), http.MethodGet, up.URL, nil)
		res, err := st.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode, *n
	}

	code, n := get()
	if code != http.StatusTooManyRequests || n != 0 || asked.Load() != 1 {
		t.Errorf("shield off: %d, %d retried, upstream asked %d times; want the 429 after one attempt", code, n, asked.Load())
	}

	asked.Store(0)
	p.shield = true
	start := time.Now()
	code, n = get()
	if code != http.StatusOK || n != 1 || asked.Load() != 2 {
		t.Errorf("shield on: %d, %d retried, upstream asked %d times; want 200 after one retry", code, n, asked.Load())
	}
	if took := time.Since(start); took < time.Second {
		t.Errorf("retried after %v, before the upstream's Retry-After (1s)", took)
	}
}

func TestRetryAfter(t *testing.T) {
	now := time.Date(2026, 12, 18, 12, 0, 0, 0, time.UTC)
	for v, want := range map[string]time.Duration{
		"": 0, "7": 7 * time.Second, "-3": 0, "soon": 0,
		now.Add(90 * time.Second).Format(http.TimeFormat): 90 * time.Second,
		now.Add(-time.Minute).Format(http.TimeFormat):     0,
	} {
		if got := retryAfter(v, now); got != want {
			t.Errorf("retryAfter(%q) = %v, want %v", v, got, want)
		}
	}
}
