// SPDX-License-Identifier: Apache-2.0

package remote_test

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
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

func setup(t *testing.T, opts remote.Options) (*remote.Fetcher, *blob.Store) {
	t.Helper()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	if opts.StallTimeout == 0 {
		opts.StallTimeout = 2 * time.Second
	}
	return remote.NewFetcher(pool, blobs, opts), blobs
}

func payload(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func sha(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func TestDownloadAndAuth(t *testing.T) {
	data := payload(100000)
	var gotAuth atomic.Value
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth.Store(r.Header.Get("Authorization"))
		w.Header().Set("Content-Type", "application/x-test")
		w.Header().Set("ETag", `"v1"`)
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{})

	u, meta, err := f.Download(context.Background(), remote.Upstream{Username: "reader", Password: "pw"}, srv.URL+"/f", blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	defer u.Discard(context.Background())
	if u.Digest != sha(data) || u.Size != int64(len(data)) {
		t.Errorf("upload = %s/%d", u.Digest, u.Size)
	}
	if meta.ContentType != "application/x-test" || meta.ETag != `"v1"` {
		t.Errorf("meta = %+v", meta)
	}
	if a, _ := gotAuth.Load().(string); !strings.HasPrefix(a, "Basic ") {
		t.Errorf("auth header = %q", a)
	}

	u2, _, err := f.Download(context.Background(), remote.Upstream{Password: "token"}, srv.URL+"/f", blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u2.Discard(context.Background())
	if a, _ := gotAuth.Load().(string); a != "Bearer token" {
		t.Errorf("bearer auth header = %q", a)
	}
}

func TestStatusHandling(t *testing.T) {
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := calls.Add(1)
		switch r.URL.Path {
		case "/missing":
			http.NotFound(w, r)
		case "/denied":
			w.WriteHeader(http.StatusForbidden)
		case "/flaky":
			if n%3 != 0 {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			_, _ = w.Write([]byte("finally"))
		case "/broken":
			w.WriteHeader(http.StatusInternalServerError)
		case "/teapot":
			w.WriteHeader(http.StatusTeapot)
		}
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{Attempts: 3})
	ctx := context.Background()

	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/missing", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrNotFound) {
		t.Errorf("404: %v", err)
	}
	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/denied", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrAuth) {
		t.Errorf("403: %v", err)
	}
	calls.Store(0)
	u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/flaky", blob.Expect{Size: -1})
	if err != nil {
		t.Fatalf("flaky upstream should succeed on the third try: %v", err)
	}
	u.Discard(ctx)
	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/broken", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrUpstream) {
		t.Errorf("persistent 500: %v", err)
	}
	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/teapot", blob.Expect{Size: -1}); err == nil {
		t.Error("418 should fail")
	}
}

// rangeServer serves data, honouring Range, and misbehaves on the first full request as configured.
func rangeServer(t *testing.T, data []byte, misbehave func(w http.ResponseWriter, half []byte)) (*httptest.Server, *atomic.Int32) {
	t.Helper()
	var ranged atomic.Int32
	var first atomic.Bool
	first.Store(true)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `"v1"`)
		w.Header().Set("Accept-Ranges", "bytes")
		if rg := r.Header.Get("Range"); rg != "" {
			ranged.Add(1)
			off, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, len(data)-1, len(data)))
			w.Header().Set("Content-Length", strconv.Itoa(len(data)-off))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data[off:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		if first.CompareAndSwap(true, false) {
			misbehave(w, data[:len(data)/2])
			return
		}
		_, _ = w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv, &ranged
}

func TestResumeAfterDroppedConnection(t *testing.T) {
	data := payload(1 << 20)
	srv, ranged := rangeServer(t, data, func(w http.ResponseWriter, half []byte) {
		_, _ = w.Write(half)
		w.(http.Flusher).Flush()
		// Kill the connection mid-body.
		conn, _, _ := w.(http.Hijacker).Hijack()
		_ = conn.Close()
	})
	f, _ := setup(t, remote.Options{})
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/big", blob.Expect{Digest: sha(data), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if ranged.Load() != 1 {
		t.Errorf("range requests = %d, want 1 (resume instead of restart)", ranged.Load())
	}
}

func TestResumeAfterStall(t *testing.T) {
	data := payload(200000)
	release := make(chan struct{})
	srv, ranged := rangeServer(t, data, func(w http.ResponseWriter, half []byte) {
		_, _ = w.Write(half)
		w.(http.Flusher).Flush()
		<-release // stall until the test ends
	})
	// Registered after rangeServer's srv.Close, so it runs first (cleanups are LIFO) and unblocks the handler.
	t.Cleanup(func() { close(release) })
	f, _ := setup(t, remote.Options{StallTimeout: 300 * time.Millisecond})
	start := time.Now()
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/stall", blob.Expect{Digest: sha(data), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if ranged.Load() != 1 || time.Since(start) > 10*time.Second {
		t.Errorf("ranged=%d after %s", ranged.Load(), time.Since(start))
	}
}

// TestResumeAfterDrip: an upstream that keeps sending, but far below remote.stallMinBytes per stallTimeout, is
// treated as stalled: the download is resumed instead of waiting on it.
func TestResumeAfterDrip(t *testing.T) {
	data := payload(200000)
	done := make(chan struct{})
	srv, ranged := rangeServer(t, data, func(w http.ResponseWriter, half []byte) {
		_, _ = w.Write(half)
		w.(http.Flusher).Flush()
		for _, c := range data[len(half):] {
			select {
			case <-done:
				return
			case <-time.After(50 * time.Millisecond): // 20 bytes/s, never 1 KiB in 300 ms
			}
			if _, err := w.Write([]byte{c}); err != nil {
				return
			}
			w.(http.Flusher).Flush()
		}
	})
	t.Cleanup(func() { close(done) })
	f, _ := setup(t, remote.Options{StallTimeout: 300 * time.Millisecond, StallMinBytes: 1 << 10})
	start := time.Now()
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/drip", blob.Expect{Digest: sha(data), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if ranged.Load() != 1 || time.Since(start) > 10*time.Second {
		t.Errorf("ranged=%d after %s", ranged.Load(), time.Since(start))
	}
}

func TestHeaderTimeoutAndDigestMismatch(t *testing.T) {
	release := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/slow" {
			<-release
		}
		_, _ = w.Write([]byte("content"))
	}))
	defer srv.Close()
	defer close(release)
	f, _ := setup(t, remote.Options{Attempts: 1})
	ctx := context.Background()
	_, _, err := f.Download(ctx, remote.Upstream{Timeout: 200 * time.Millisecond}, srv.URL+"/slow", blob.Expect{Size: -1})
	if err == nil || !strings.Contains(err.Error(), "no response from upstream") {
		t.Errorf("header timeout: %v", err)
	}
	_, _, err = f.Download(ctx, remote.Upstream{}, srv.URL+"/x", blob.Expect{Digest: sha([]byte("other")), Size: -1})
	if !errors.Is(err, blob.ErrDigestMismatch) {
		t.Errorf("digest mismatch: %v", err)
	}
}

// TestOnceAcrossNodes runs two fetchers on one database, as two nodes, with many concurrent callers each.
// The upstream must be contacted exactly once.
func TestOnceAcrossNodes(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	nodeA := remote.NewFetcher(pool, blobs, remote.Options{})
	nodeB := remote.NewFetcher(pool, blobs, remote.Options{})

	data := payload(50000)
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(200 * time.Millisecond) // make the race window wide
		_, _ = w.Write(data)
	}))
	defer srv.Close()

	var mu sync.Mutex
	stored := false
	done := func(context.Context, db.Conn) (bool, error) {
		mu.Lock()
		defer mu.Unlock()
		return stored, nil
	}
	fetchWith := func(f *remote.Fetcher) func(context.Context, db.Conn) error {
		return func(ctx context.Context, _ db.Conn) error {
			u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/pkg", blob.Expect{Size: -1})
			if err != nil {
				return err
			}
			u.Discard(ctx)
			mu.Lock()
			stored = true
			mu.Unlock()
			return nil
		}
	}

	var wg sync.WaitGroup
	for i := range 20 {
		f := nodeA
		if i%2 == 1 {
			f = nodeB
		}
		wg.Go(func() {
			if err := f.Once(context.Background(), "repo/pkg", done, fetchWith(f)); err != nil {
				t.Errorf("Once: %v", err)
			}
		})
	}
	wg.Wait()
	if n := hits.Load(); n != 1 {
		t.Errorf("upstream contacted %d times by 20 callers on 2 nodes, want 1", n)
	}
}

func TestOnceCallerCancelDoesNotAbortSharedFetch(t *testing.T) {
	f, _ := setup(t, remote.Options{})
	started := make(chan struct{})
	finished := make(chan struct{})
	ctx, cancel := context.WithCancel(context.Background())
	go func() {
		err := f.Once(ctx, "k", func(context.Context, db.Conn) (bool, error) { return false, nil }, func(c context.Context, _ db.Conn) error {
			close(started)
			select {
			case <-time.After(300 * time.Millisecond):
				close(finished)
				return nil
			case <-c.Done():
				return c.Err()
			}
		})
		if !errors.Is(err, context.Canceled) {
			t.Errorf("cancelled caller got %v", err)
		}
	}()
	<-started
	cancel()
	select {
	case <-finished:
	case <-time.After(5 * time.Second):
		t.Fatal("shared fetch was aborted by one caller's cancellation")
	}
}

// killAfter writes b, then drops the connection mid-body.
func killAfter(w http.ResponseWriter, b []byte) {
	_, _ = w.Write(b)
	w.(http.Flusher).Flush()
	conn, _, _ := w.(http.Hijacker).Hijack()
	_ = conn.Close()
}

func TestNoValidatorRestartsInsteadOfResuming(t *testing.T) {
	v1, v2 := payload(1<<20), payload(1<<20)
	var ranged, calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// No ETag or Last-Modified; the content changes after the first request.
		if rg := r.Header.Get("Range"); rg != "" {
			ranged.Add(1)
			off, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, len(v2)-1, len(v2)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(v2[off:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(v1)))
		if calls.Add(1) == 1 {
			killAfter(w, v1[:len(v1)/2])
			return
		}
		_, _ = w.Write(v2)
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{})
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/f", blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if u.Digest != sha(v2) || ranged.Load() != 0 {
		t.Errorf("digest is v2: %v, range requests = %d; want a restart from byte 0", u.Digest == sha(v2), ranged.Load())
	}
}

func TestWeakETagResumesWithLastModified(t *testing.T) {
	data := payload(1 << 20)
	const lm = "Wed, 01 Jan 2025 00:00:00 GMT"
	var ifRange atomic.Value
	var calls atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("ETag", `W/"weak"`)
		w.Header().Set("Last-Modified", lm)
		if rg := r.Header.Get("Range"); rg != "" {
			ifRange.Store(r.Header.Get("If-Range"))
			off, _ := strconv.Atoi(strings.TrimSuffix(strings.TrimPrefix(rg, "bytes="), "-"))
			w.Header().Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", off, len(data)-1, len(data)))
			w.WriteHeader(http.StatusPartialContent)
			_, _ = w.Write(data[off:])
			return
		}
		w.Header().Set("Content-Length", strconv.Itoa(len(data)))
		if calls.Add(1) == 1 {
			killAfter(w, data[:len(data)/2])
			return
		}
		_, _ = w.Write(data)
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{})
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/f", blob.Expect{Digest: sha(data), Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if got, _ := ifRange.Load().(string); got != lm {
		t.Errorf("If-Range = %q, want Last-Modified %q", got, lm)
	}
}

func TestContentEncodingKeptAsServed(t *testing.T) {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	_, _ = zw.Write(payload(10000))
	_ = zw.Close()
	gz := buf.Bytes()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Encoding", "gzip")
		_, _ = w.Write(gz)
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{})
	u, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/pkg.tar.gz", blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	u.Discard(context.Background())
	if u.Digest != sha(gz) {
		t.Error("cached bytes differ from the bytes the upstream served (transparently decompressed?)")
	}
}

func TestTransportErrorRedactsSignedURL(t *testing.T) {
	dead := httptest.NewServer(http.NotFoundHandler())
	deadURL := dead.URL
	dead.Close()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, deadURL+"/blob?X-Amz-Signature=topsecret", http.StatusFound)
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{Attempts: 1})
	_, _, err := f.Download(context.Background(), remote.Upstream{}, srv.URL+"/f", blob.Expect{Size: -1})
	if err == nil || strings.Contains(err.Error(), "topsecret") {
		t.Errorf("error leaks the signed URL or is nil: %v", err)
	}
}

// TestOnceFliesAgainAfterFailover: a flight whose database session ends (a failover; here the session terminates
// itself) runs again on a new session instead of failing its callers. Other failures are not retried.
func TestOnceFliesAgainAfterFailover(t *testing.T) {
	f, _ := setup(t, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	var calls atomic.Int32
	err := f.Once(context.Background(), "k", notDone, func(ctx context.Context, conn db.Conn) error {
		if calls.Add(1) == 1 {
			_, err := conn.Exec(ctx, "SELECT pg_terminate_backend(pg_backend_pid())")
			if !db.Unavailable(err) {
				t.Errorf("session ended: %v", err)
			}
			return fmt.Errorf("store the file: %w", err)
		}
		return nil
	})
	if err != nil || calls.Load() != 2 {
		t.Errorf("Once = %v after %d fetches; want success after 2", err, calls.Load())
	}

	calls.Store(0)
	boom := errors.New("disk full")
	err = f.Once(context.Background(), "k2", notDone, func(context.Context, db.Conn) error {
		calls.Add(1)
		return boom
	})
	if !errors.Is(err, boom) || calls.Load() != 1 {
		t.Errorf("Once = %v after %d fetches; want the error after 1", err, calls.Load())
	}
}
