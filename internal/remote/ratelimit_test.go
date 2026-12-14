// SPDX-License-Identifier: Apache-2.0

package remote_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// fakeClock moves on by each wait at once, recording it, so that waits of minutes take no time.
type fakeClock struct {
	mu    sync.Mutex
	now   time.Time
	waits []time.Duration
}

func newFakeClock() *fakeClock { return &fakeClock{now: time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)} }

func (c *fakeClock) Now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.now
}

func (c *fakeClock) After(d time.Duration) <-chan time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	if d > 0 {
		c.now = c.now.Add(d)
		c.waits = append(c.waits, d)
	}
	ch := make(chan time.Time, 1)
	ch <- c.now
	return ch
}

func (c *fakeClock) slept() (time.Duration, []time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	var sum time.Duration
	for _, w := range c.waits {
		sum += w
	}
	return sum, append([]time.Duration(nil), c.waits...)
}

// limitedUpstream answers its first `limited` requests with status and the Retry-After retryAfter returns ("" for
// none), then "ok".
func limitedUpstream(t *testing.T, limited int32, status int, retryAfter func() string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) <= limited {
			if v := retryAfter(); v != "" {
				w.Header().Set("Retry-After", v)
			}
			w.WriteHeader(status)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	t.Cleanup(srv.Close)
	return srv, &hits
}

// fetcher returns a fetcher on clock c (nil: the real clock) for in-memory fetches.
func fetcher(opts remote.Options, c remote.Clock) *remote.Fetcher {
	f := remote.NewFetcher(nil, nil, opts)
	if c != nil {
		remote.SetClock(f, c)
	}
	return f
}

// TestRateLimitRetryAfter: a 429 or 503 is retried after the wait its Retry-After asks for, in seconds or as an
// HTTP date, or after an exponential, jittered backoff without one; rate-limit answers do not use up the attempts,
// and the fetch succeeds once the upstream lets it through within the rate-limit wait.
func TestRateLimitRetryAfter(t *testing.T) {
	for _, c := range []struct {
		name       string
		status     int
		retryAfter func(clk *fakeClock) string
		check      func(t *testing.T, waits []time.Duration)
	}{
		{"seconds", http.StatusTooManyRequests, func(*fakeClock) string { return "40" }, func(t *testing.T, waits []time.Duration) {
			if len(waits) != 3 || waits[0] != 40*time.Second || waits[1] != 40*time.Second || waits[2] != 40*time.Second {
				t.Errorf("waits %v, want 3 × 40s (Retry-After)", waits)
			}
		}},
		{"HTTP date", http.StatusServiceUnavailable, func(clk *fakeClock) string {
			return clk.Now().Add(35 * time.Second).UTC().Format(http.TimeFormat)
		}, func(t *testing.T, waits []time.Duration) {
			if len(waits) != 3 || waits[0] != 35*time.Second || waits[1] != 35*time.Second || waits[2] != 35*time.Second {
				t.Errorf("waits %v, want 3 × 35s (Retry-After date)", waits)
			}
		}},
		{"none", http.StatusTooManyRequests, func(*fakeClock) string { return "" }, func(t *testing.T, waits []time.Duration) {
			if len(waits) != 3 {
				t.Fatalf("waits %v, want 3", waits)
			}
			for i, w := range waits {
				base := time.Second << i
				if w < base/2 || w > base {
					t.Errorf("wait %d = %v, want a jittered backoff in [%v, %v]", i, w, base/2, base)
				}
			}
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			clk := newFakeClock()
			srv, hits := limitedUpstream(t, 3, c.status, func() string { return c.retryAfter(clk) })
			// One attempt: rate limits are retried within the rate-limit wait, not the attempts.
			f := fetcher(remote.Options{Attempts: 1}, clk)
			body, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/index.json", 1024)
			if err != nil || string(body) != "ok" {
				t.Fatalf("fetch = %q, %v; want ok once the upstream recovers", body, err)
			}
			if hits.Load() != 4 {
				t.Errorf("upstream asked %d times, want 4", hits.Load())
			}
			_, waits := clk.slept()
			c.check(t, waits)
		})
	}
}

// TestRateLimitWaitExhausted: an upstream that keeps rate limiting is retried until the rate-limit wait is used up,
// and one whose Retry-After is past the wait fails at once; both fail with a RateLimitError carrying the wait
// still asked for, and while the host backs off a new fetch fails without asking it.
func TestRateLimitWaitExhausted(t *testing.T) {
	t.Run("budget", func(t *testing.T) {
		clk := newFakeClock()
		srv, hits := limitedUpstream(t, 1000, http.StatusTooManyRequests, func() string { return "30" })
		f := fetcher(remote.Options{RateLimitWait: 2 * time.Minute}, clk)
		_, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/f", 1024)
		var rl *remote.RateLimitError
		if !errors.As(err, &rl) || !errors.Is(err, remote.ErrRateLimited) || !errors.Is(err, remote.ErrUpstream) || rl.RetryAfter != 30*time.Second {
			t.Fatalf("err = %v, want a RateLimitError asking for 30s", err)
		}
		if total, _ := clk.slept(); total != 2*time.Minute || hits.Load() != 5 {
			t.Errorf("waited %v over %d requests, want 2m over 5 (at 0, 30s, 1m, 1m30s, 2m)", total, hits.Load())
		}
	})
	t.Run("per upstream", func(t *testing.T) {
		clk := newFakeClock()
		srv, hits := limitedUpstream(t, 1000, http.StatusTooManyRequests, func() string { return "30" })
		f := fetcher(remote.Options{}, clk)
		_, _, err := f.Fetch(context.Background(), remote.Upstream{RateLimitWait: 45 * time.Second}, srv.URL+"/f", 1024)
		if !errors.Is(err, remote.ErrRateLimited) || hits.Load() != 2 {
			t.Errorf("err = %v after %d requests, want a rate limit after 2 (the upstream's 45s wait)", err, hits.Load())
		}
	})
	t.Run("Retry-After past the wait", func(t *testing.T) {
		clk := newFakeClock()
		srv, hits := limitedUpstream(t, 1000, http.StatusServiceUnavailable, func() string {
			return clk.Now().Add(10 * time.Minute).UTC().Format(http.TimeFormat)
		})
		f := fetcher(remote.Options{}, clk)
		var rl *remote.RateLimitError
		if _, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/f", 1024); !errors.As(err, &rl) || rl.RetryAfter != 10*time.Minute {
			t.Fatalf("err = %v, want a RateLimitError asking for 10m", err)
		}
		if total, _ := clk.slept(); total != 0 || hits.Load() != 1 {
			t.Errorf("waited %v over %d requests, want none over 1: the upstream asks for more than the wait", total, hits.Load())
		}
		// The host backs off: another file on it fails at once, without a request.
		clk.After(time.Minute)
		if _, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/g", 1024); !errors.As(err, &rl) || rl.RetryAfter != 9*time.Minute {
			t.Errorf("err = %v, want a RateLimitError asking for the 9m left", err)
		}
		if _, err := f.Head(context.Background(), remote.Upstream{}, srv.URL+"/g"); !errors.Is(err, remote.ErrRateLimited) {
			t.Errorf("HEAD: %v, want a rate limit", err)
		}
		if hits.Load() != 1 {
			t.Errorf("upstream asked %d times, want 1", hits.Load())
		}
	})
}

// TestRateLimitDownload: a download is retried through a rate limit like a document.
func TestRateLimitDownload(t *testing.T) {
	clk := newFakeClock()
	srv, hits := limitedUpstream(t, 2, http.StatusTooManyRequests, func() string { return "50" })
	f, _ := setup(t, remote.Options{Attempts: 1})
	remote.SetClock(f, clk)
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/file", blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if total, _ := clk.slept(); total != 100*time.Second || hits.Load() != 3 {
		t.Errorf("waited %v over %d requests, want 100s over 3", total, hits.Load())
	}
}

// TestRateLimitSharedPerHost: while a host backs off, the node's other requests to it wait for the end of the
// backoff instead of asking it, then one goes first: the upstream sees a single rate-limited request, not one per
// caller.
func TestRateLimitSharedPerHost(t *testing.T) {
	var hits, limited atomic.Int32
	var mu sync.Mutex
	var until time.Time
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		mu.Lock()
		if until.IsZero() {
			until = time.Now().Add(time.Second)
		}
		limit := time.Now().Before(until)
		mu.Unlock()
		if limit {
			limited.Add(1)
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	f := fetcher(remote.Options{}, nil)
	ctx := context.Background()

	first := make(chan error, 1)
	go func() {
		_, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/first", 1024)
		first <- err
	}()
	for limited.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(50 * time.Millisecond) // the 429 is recorded
	const n = 20
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			if _, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/f"+strconv.Itoa(i), 1024); err != nil {
				t.Errorf("fetch %d: %v", i, err)
			}
		})
	}
	wg.Wait()
	if err := <-first; err != nil {
		t.Fatal(err)
	}
	if limited.Load() != 1 || hits.Load() != n+2 {
		t.Errorf("upstream answered %d requests, %d of them rate limited; want %d with one rate limited: callers "+
			"must wait for the host's backoff instead of sending their own requests", hits.Load(), limited.Load(), n+2)
	}
}

// TestRateLimitClientGone: a caller that gives up stops waiting at once.
func TestRateLimitClientGone(t *testing.T) {
	srv, hits := limitedUpstream(t, 1000, http.StatusTooManyRequests, func() string { return "60" })
	f := fetcher(remote.Options{}, nil)
	for _, name := range []string{"own rate limit", "host backing off"} {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		start := time.Now()
		_, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/f", 1024)
		cancel()
		if !errors.Is(err, context.DeadlineExceeded) || time.Since(start) > 2*time.Second {
			t.Errorf("%s: %v after %v, want the context's error at once", name, err, time.Since(start))
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream asked %d times, want 1", hits.Load())
	}
}

// TestOnceSharesRateLimits: a node waiting for another's fetch of the same file gets that fetch's rate limit, with
// its Retry-After, instead of asking the upstream itself.
func TestOnceSharesRateLimits(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	a, b := remote.NewFetcher(pool, blobs, remote.Options{}), remote.NewFetcher(pool, blobs, remote.Options{})
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		time.Sleep(300 * time.Millisecond) // the other node arrives while this fetch runs
		w.Header().Set("Retry-After", "600")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	fetchWith := func(f *remote.Fetcher) func(context.Context, db.Conn) error {
		return func(ctx context.Context, _ db.Conn) error {
			u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/lib.jar", blob.Expect{Size: -1})
			if err == nil {
				u.Discard(ctx)
			}
			return err
		}
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- a.Once(context.Background(), "repo\x00lib.jar", notDone, fetchWith(a)) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errB <- b.Once(context.Background(), "repo\x00lib.jar", notDone, fetchWith(b)) }()
	for i, err := range []error{<-errA, <-errB} {
		var rl *remote.RateLimitError
		if !errors.As(err, &rl) || rl.RetryAfter < 590*time.Second || rl.RetryAfter > 600*time.Second {
			t.Errorf("node %d: %v, want a rate limit asking for about 600s", i, err)
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream asked %d times, want 1", hits.Load())
	}
}
