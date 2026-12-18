// SPDX-License-Identifier: Apache-2.0

package remote_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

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

// TestOnceRateLimitHoldsNoConnection: flights rate limited by their upstream wait for it without holding a pool
// connection (or the lock), so a node with more such fetches than connections still answers database queries;
// past MaxRateLimited waiting flights, further ones fail at once; and once their callers are gone, the waiting
// flights end. One host's rate limit takes at most half the slots, leaving room for other hosts'.
func TestOnceRateLimitHoldsNoConnection(t *testing.T) {
	pool, err := db.Open(context.Background(), db.Config{URL: dbtest.URL(t), MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(pool)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "60")
		w.WriteHeader(http.StatusTooManyRequests)
	}))
	defer srv.Close()
	other := httptest.NewServer(srv.Config.Handler) // another host
	defer other.Close()
	f := remote.NewFetcher(pool, nil, remote.Options{}) // MaxRateLimited: half the 8 connections, 2 per host
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }

	const n = 12
	ctx, cancel := context.WithCancel(context.Background())
	errs := make(chan error, n)
	for i := range n {
		go func() {
			p := srv.URL + "/f" + strconv.Itoa(i)
			errs <- f.Once(ctx, p, notDone, func(ctx context.Context, _ db.Conn) error {
				_, _, err := f.Fetch(ctx, remote.Upstream{}, p, 1024)
				return err
			})
		}()
		if i == 0 {
			// The first flight's rate limit closes the host's gate before the others start (nothing serialises
			// requests to a host until then).
			eventually(t, 2*time.Second, func() bool { return remote.Waiting(f) == 1 }, "the first flight is not waiting")
		}
	}
	time.Sleep(500 * time.Millisecond) // every flight met the rate limit
	qctx, qcancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer qcancel()
	var one int
	if err := pool.QueryRow(qctx, "SELECT 1").Scan(&one); err != nil {
		t.Errorf("a query while %d flights wait for a rate limit: %v (the pool is held by the waits)", n, err)
	}
	// Past the host's share of the cap, flights fail at once with a rate limit.
	for i := range n - 2 {
		select {
		case err := <-errs:
			if !errors.Is(err, remote.ErrRateLimited) {
				t.Errorf("a flight past the cap: %v, want a rate limit", err)
			}
		case <-time.After(time.Second):
			t.Errorf("%d flights past the cap did not fail at once", n-2-i)
		}
	}
	if w := remote.Waiting(f); w != 2 {
		t.Errorf("%d flights waiting, want 2 (the host's share)", w)
	}
	// Another host still gets a slot.
	go func() {
		p := other.URL + "/g"
		errs <- f.Once(ctx, p, notDone, func(ctx context.Context, _ db.Conn) error {
			_, _, err := f.Fetch(ctx, remote.Upstream{}, p, 1024)
			return err
		})
	}()
	time.Sleep(300 * time.Millisecond)
	select {
	case err := <-errs:
		t.Errorf("a flight to another host: %v, want it waiting", err)
	default:
	}
	if w := remote.Waiting(f); w != 3 {
		t.Errorf("%d flights waiting, want 3", w)
	}
	if hits.Load() != 2 {
		t.Errorf("upstreams asked %d times, want 2", hits.Load())
	}

	cancel()
	for range 3 {
		select {
		case err := <-errs:
			if !errors.Is(err, context.Canceled) {
				t.Errorf("a cancelled caller: %v", err)
			}
		case <-time.After(time.Second):
			t.Error("a cancelled caller is still waiting")
		}
	}
	deadline := time.Now().Add(2 * time.Second)
	for remote.Waiting(f) != 0 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if w := remote.Waiting(f); w != 0 {
		t.Errorf("%d flights still waiting after every caller left", w)
	}
}

// TestErrorPageIsNoRateLimit: an HTML or text page served for a binary (a soft 404, a login page) is a failed
// attempt, retried up to the attempts, and does not hold the host back; only a known rate-limit text is a rate
// limit.
func TestErrorPageIsNoRateLimit(t *testing.T) {
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		if r.URL.Path == "/missing-1.0.jar" {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html><body>Sign in</body></html>"))
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	clk := newFakeClock()
	f := fetcher(remote.Options{Attempts: 2}, clk)
	_, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/missing-1.0.jar", 1024)
	if !errors.Is(err, remote.ErrUpstream) || errors.Is(err, remote.ErrRateLimited) || hits.Load() != 2 {
		t.Errorf("err = %v after %d requests, want an upstream error (not a rate limit) after the 2 attempts", err, hits.Load())
	}
	if total, _ := clk.slept(); total > 5*time.Second {
		t.Errorf("waited %v, want only the attempts' backoff", total)
	}
	if body, _, err := f.Fetch(context.Background(), remote.Upstream{}, srv.URL+"/other", 1024); err != nil || string(body) != "ok" || hits.Load() != 3 {
		t.Errorf("a healthy fetch on the host: %q, %v", body, err)
	}
	if remote.Gates(f) != 0 {
		t.Errorf("%d gates, want none: the page is no rate limit", remote.Gates(f))
	}
}

// roundTripFunc is an http.RoundTripper.
type roundTripFunc func(*http.Request) (*http.Response, error)

func (fn roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return fn(r) }

// TestRateLimitGates: gates are kept per host and credentials (an anonymous remote's rate limit does not hold
// back one with credentials), expired ones are pruned, and there are never more than 1000.
func TestRateLimitGates(t *testing.T) {
	var mu sync.Mutex
	asked := map[string]int{}
	clk := newFakeClock()
	f := fetcher(remote.Options{Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
		mu.Lock()
		asked[r.URL.Host+" "+r.Header.Get("Authorization")]++
		mu.Unlock()
		return &http.Response{StatusCode: http.StatusTooManyRequests, Header: http.Header{"Retry-After": {"600"}},
			Body: http.NoBody, Request: r}, nil
	})}, clk)
	ctx := context.Background()
	anon, authed := remote.Upstream{Label: "anon"}, remote.Upstream{Label: "authed", Username: "reader", Password: "pw"}
	for range 2 {
		_, _, _ = f.Fetch(ctx, anon, "http://registry.example.org/a", 1024)
		_, _, _ = f.Fetch(ctx, authed, "http://registry.example.org/b", 1024)
	}
	mu.Lock()
	if len(asked) != 2 || asked["registry.example.org "] != 1 {
		t.Errorf("requests %v, want one anonymous and one authenticated: each backs off on its own", asked)
	}
	mu.Unlock()

	for i := range 1100 {
		_, _, _ = f.Fetch(ctx, anon, "http://h"+strconv.Itoa(i)+".example.org/f", 1024)
	}
	if n := remote.Gates(f); n > 1000 {
		t.Errorf("%d gates, want at most 1000", n)
	}
	clk.After(time.Hour) // every backoff is over
	_, _, _ = f.Fetch(ctx, anon, "http://new.example.org/f", 1024)
	if n := remote.Gates(f); n != 1 {
		t.Errorf("%d gates after every backoff ended, want 1: the expired ones are pruned", n)
	}
}

// TestOnceRateLimitBackoffGrows: a flight that flies again after each rate limit keeps its backoff growing, as one
// fetch does, instead of starting over: the upstream is asked about as often as by a plain fetch.
func TestOnceRateLimitBackoffGrows(t *testing.T) {
	pool := dbtest.New(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		hits.Add(1)
		w.WriteHeader(http.StatusTooManyRequests) // no Retry-After: the backoff decides
	}))
	defer srv.Close()
	f := remote.NewFetcher(pool, nil, remote.Options{RateLimitWait: 8 * time.Second})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	err := f.Once(context.Background(), "k", notDone, func(ctx context.Context, _ db.Conn) error {
		_, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/f", 1024)
		return err
	})
	// Waits of 0.5-1s, 1-2s, 2-4s, 4-8s fit 8s at most 4 times (5 requests); without the growth, 0.5-1s each
	// would be up to 16.
	if !errors.Is(err, remote.ErrRateLimited) || hits.Load() > 5 {
		t.Errorf("err = %v after %d requests, want a rate limit after at most 5", err, hits.Load())
	}
}

// TestOnceRateLimitRejoin: a caller joining a flight whose earlier callers all left keeps the flight going through
// a rate limit: it gets the file once the rate limit passes.
func TestOnceRateLimitRejoin(t *testing.T) {
	pool := dbtest.New(t)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		if hits.Add(1) == 1 {
			time.Sleep(300 * time.Millisecond) // the first caller leaves and the second joins meanwhile
			w.Header().Set("Retry-After", "1")
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	f := remote.NewFetcher(pool, nil, remote.Options{})
	var fetched atomic.Bool
	done := func(context.Context, db.Conn) (bool, error) { return fetched.Load(), nil }
	fetch := func(ctx context.Context, _ db.Conn) error {
		_, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/f", 1024)
		if err == nil {
			fetched.Store(true)
		}
		return err
	}
	ctx, cancel := context.WithCancel(context.Background())
	first := make(chan error, 1)
	go func() { first <- f.Once(ctx, "k", done, fetch) }()
	for hits.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	cancel()
	if err := <-first; !errors.Is(err, context.Canceled) {
		t.Fatalf("the cancelled caller: %v", err)
	}
	time.Sleep(50 * time.Millisecond)
	start := time.Now()
	if err := f.Once(context.Background(), "k", done, fetch); err != nil || !fetched.Load() {
		t.Errorf("the caller that joined later: %v after %v, want the file once the rate limit passed", err, time.Since(start))
	}
	if hits.Load() != 2 {
		t.Errorf("upstream asked %d times, want 2: the second caller shares the first flight", hits.Load())
	}
}

// TestOnceRateLimitAfterDownload: a rate limit met after the flight downloaded its file (on the checksum, say) is
// waited out in place, so the file is not downloaded again.
func TestOnceRateLimitAfterDownload(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	var jars, sums atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/lib.bin":
			jars.Add(1)
			_, _ = w.Write([]byte("\x00\x01 library"))
		case "/lib.bin.sha1":
			if sums.Add(1) == 1 {
				w.Header().Set("Retry-After", "1")
				w.WriteHeader(http.StatusTooManyRequests)
				return
			}
			_, _ = w.Write([]byte("checksum"))
		}
	}))
	defer srv.Close()
	f := remote.NewFetcher(pool, blobs, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	err := f.Once(context.Background(), "k", notDone, func(ctx context.Context, _ db.Conn) error {
		u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/lib.bin", blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, _, err = f.Fetch(ctx, remote.Upstream{}, srv.URL+"/lib.bin.sha1", 1024)
		return err
	})
	if err != nil || jars.Load() != 1 || sums.Load() != 2 {
		t.Errorf("err = %v, file downloaded %d times, checksum %d; want success with 1 and 2", err, jars.Load(), sums.Load())
	}
}

// inPlaceUpstream serves /f*.bin and rate limits every /f*.bin.sha1 with Retry-After: after seconds.
func inPlaceUpstream(t *testing.T, after string) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var files atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, ".sha1") {
			w.Header().Set("Retry-After", after)
			w.WriteHeader(http.StatusTooManyRequests)
			return
		}
		files.Add(1)
		_, _ = w.Write([]byte("\x00\x01 library"))
	}))
	t.Cleanup(srv.Close)
	return srv, &files
}

// downloadThenSum is a flight that downloads name and then its checksum.
func downloadThenSum(f *remote.Fetcher, url string) func(context.Context, db.Conn) error {
	return func(ctx context.Context, _ db.Conn) error {
		u, _, err := f.Download(ctx, remote.Upstream{RateLimitWait: 20 * time.Second}, url, blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, _, err = f.Fetch(ctx, remote.Upstream{RateLimitWait: 20 * time.Second}, url+".sha1", 1024)
		return err
	}
}

func eventually(t *testing.T, within time.Duration, cond func() bool, msg string, args ...any) {
	t.Helper()
	for end := time.Now().Add(within); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(end) {
			t.Errorf(msg, args...)
			return
		}
	}
}

func inPlacePool(t *testing.T) (*pgxpool.Pool, *blob.Store) {
	t.Helper()
	pool, err := db.Open(context.Background(), db.Config{URL: dbtest.URL(t), MaxConns: 8})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(pool) })
	d, _ := fs.New(t.TempDir())
	return pool, blob.NewStore(pool, d)
}

// A rate limit waited out in place (after a download) holds the flight's connection only while it has callers.
func TestOnceInPlaceWaitCallersGone(t *testing.T) {
	pool, blobs := inPlacePool(t)
	srv, _ := inPlaceUpstream(t, "6")
	f := remote.NewFetcher(pool, blobs, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	go func() { errc <- f.Once(ctx, "k", notDone, downloadThenSum(f, srv.URL+"/f.bin")) }()
	eventually(t, 2*time.Second, func() bool { return remote.Waiting(f) == 1 }, "the flight is not waiting in place")
	if c := pool.Stat().AcquiredConns(); c == 0 {
		t.Fatalf("no connection held while waiting in place")
	}
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller: %v", err)
	}
	eventually(t, time.Second, func() bool { return pool.Stat().AcquiredConns() == 0 && remote.Waiting(f) == 0 },
		"%d connections and %d slots still held a second after the last caller left", pool.Stat().AcquiredConns(), remote.Waiting(f))
}

// A rate limit longer than an in-place wait may last is waited out outside the flight, without its connection.
func TestOnceInPlaceWaitBounded(t *testing.T) {
	pool, blobs := inPlacePool(t)
	srv, files := inPlaceUpstream(t, "17")
	f := remote.NewFetcher(pool, blobs, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	errc := make(chan error, 1)
	go func() { errc <- f.Once(ctx, "k", notDone, downloadThenSum(f, srv.URL+"/f.bin")) }()
	eventually(t, 2*time.Second, func() bool { return remote.Waiting(f) == 1 }, "the flight is not waiting")
	time.Sleep(200 * time.Millisecond)
	if c := pool.Stat().AcquiredConns(); c != 0 || files.Load() != 1 {
		t.Errorf("%d connections held, file downloaded %d times; want 0 and 1 (waiting outside the flight)", c, files.Load())
	}
	cancel()
	if err := <-errc; !errors.Is(err, context.Canceled) {
		t.Errorf("the caller: %v", err)
	}
}

// Few flights wait in place at once: the others wait outside, without a connection.
func TestOnceInPlaceWaitCap(t *testing.T) {
	pool, blobs := inPlacePool(t)
	f := remote.NewFetcher(pool, blobs, remote.Options{MaxRateLimited: 8}) // 2 in place
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	ctx, cancel := context.WithCancel(context.Background())
	const n = 4
	errc := make(chan error, n)
	for i := range n {
		// One host each: a host's rate limit would stop the others before their download.
		srv, _ := inPlaceUpstream(t, "6")
		p := srv.URL + "/f" + strconv.Itoa(i) + ".bin"
		go func() { errc <- f.Once(ctx, p, notDone, downloadThenSum(f, p)) }()
	}
	eventually(t, 3*time.Second, func() bool { return remote.Waiting(f) == n }, "%d flights waiting, want %d", remote.Waiting(f), n)
	time.Sleep(200 * time.Millisecond)
	if c := pool.Stat().AcquiredConns(); c > 2 {
		t.Errorf("%d connections held by %d rate-limited flights, want at most 2 (the in-place cap)", c, n)
	}
	cancel()
	for range n {
		if err := <-errc; !errors.Is(err, context.Canceled) {
			t.Errorf("a caller: %v", err)
		}
	}
}
