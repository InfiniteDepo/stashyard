// SPDX-License-Identifier: Apache-2.0

package remote_test

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// ratePom is a .pom that mentions the rate-limit text: a document, not the page.
const ratePom = `<?xml version="1.0"?><project><artifactId>limiter</artifactId>` +
	`<description>Answers "Your IP has exceeded rate limits" to clients over quota.</description></project>`

const sonatypeRateLimit = "Your ip has exceeded rate limits. Find out more here https://central.sonatype.org/faq/429-error/"

// TestErrorPagesAreRetriedLike429: an upstream answering 200 with a known rate-limit text, or with an HTML or text
// page for a binary archive, is retried like a 429 and the page is never handed to the caller; once the upstream
// recovers the real file comes through. Ordinary text files and small binaries are left alone.
func TestErrorPagesAreRetriedLike429(t *testing.T) {
	jar := []byte("PK\x03\x04 the real jar")
	var limited atomic.Int32 // number of requests still to answer with an error page
	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		switch r.URL.Path {
		case "/rate-limited/lib-1.0.jar", "/rate-limited/lib-1.0.jar.sha1":
			if limited.Add(-1) >= 0 {
				w.Header().Set("Content-Type", "text/plain")
				_, _ = w.Write([]byte(sonatypeRateLimit))
				return
			}
			w.Header().Set("Content-Type", "application/java-archive")
			_, _ = w.Write(jar)
		case "/html/pkg-1.0.tgz":
			if limited.Add(-1) >= 0 {
				w.Header().Set("Content-Type", "text/html; charset=utf-8")
				_, _ = w.Write([]byte("<html><body>Service busy</body></html>"))
				return
			}
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(jar)
		case "/octet/lib.1.0.0.nupkg":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("<!DOCTYPE html><html><body>Too many requests</body></html>"))
		case "/apache/pkg-1.0.tgz": // a real archive an old server labels text/plain
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("\x1f\x8b\x08\x00 gzip bytes"))
		case "/lib-1.0.pom": // a small document that merely mentions the text
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte(ratePom))
		case "/notes.txt":
			w.Header().Set("Content-Type", "text/plain")
			_, _ = w.Write([]byte("rate limits are described in the docs"))
		case "/gz-text/Packages.gz":
			w.Header().Set("Content-Type", "text/plain")
			w.Header().Set("Content-Encoding", "gzip")
			_, _ = w.Write(jar)
		case "/small.bin":
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write(jar)
		}
	}))
	defer srv.Close()
	f, _ := setup(t, remote.Options{Attempts: 3})
	remote.SetClock(f, newFakeClock()) // the rate-limit waits pass at once
	ctx := context.Background()

	// Always rate-limited: no attempt succeeds, the result is a rate-limit error (a 503 with Retry-After), never a
	// file.
	limited.Store(1000)
	hits.Store(0)
	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/rate-limited/lib-1.0.jar", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrRateLimited) {
		t.Errorf("rate-limited download: %v, want a rate-limit error", err)
	}
	if n := hits.Load(); n <= 3 {
		t.Errorf("rate-limited download tried %d times, want more than the 3 attempts (retried like a 429, for the rate-limit wait)", n)
	}
	if _, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+"/rate-limited/lib-1.0.jar.sha1", 1024); !errors.Is(err, remote.ErrUpstream) {
		t.Errorf("rate-limited checksum: %v, want an upstream error", err)
	}
	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/html/pkg-1.0.tgz", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrUpstream) {
		t.Errorf("HTML page for a .tgz: %v, want an upstream error", err)
	}

	if _, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/octet/lib.1.0.0.nupkg", blob.Expect{Size: -1}); !errors.Is(err, remote.ErrUpstream) {
		t.Errorf("HTML page served as a binary .nupkg: %v, want an upstream error", err)
	}

	// A passing rate limit is retried through.
	for _, p := range []string{"/rate-limited/lib-1.0.jar", "/html/pkg-1.0.tgz"} {
		limited.Store(1)
		u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+p, blob.Expect{Size: -1})
		if err != nil {
			t.Fatalf("%s after the rate limit passed: %v", p, err)
		}
		if u.Digest != sha(jar) {
			t.Errorf("%s = %s, want the real file", p, u.Digest)
		}
		u.Discard(ctx)
	}

	// Not error pages: a text file mentioning rate limits, a gzip-encoded text file named .gz, a small binary, and
	// an archive labelled text/plain.
	for _, p := range []string{"/notes.txt", "/gz-text/Packages.gz", "/small.bin", "/apache/pkg-1.0.tgz", "/lib-1.0.pom"} {
		body, _, err := f.Fetch(ctx, remote.Upstream{}, srv.URL+p, 1024)
		if err != nil {
			t.Errorf("%s: %v", p, err)
		}
		if p == "/small.bin" && !bytes.Equal(body, jar) {
			t.Errorf("%s = %q, the peeked bytes must be replayed", p, body)
		}
	}
}

// TestOnceSharesFailures: concurrent callers on two nodes ask for a file the upstream does not have while one of
// them fetches it; the upstream is asked once and every caller gets the 404. The failure is not remembered: a later
// call asks the upstream again.
func TestOnceSharesFailures(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	nodes := []*remote.Fetcher{remote.NewFetcher(pool, blobs, remote.Options{}), remote.NewFetcher(pool, blobs, remote.Options{})}

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(300 * time.Millisecond) // every caller arrives while the first fetch runs
		http.NotFound(w, r)
	}))
	defer srv.Close()
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	fetchWith := func(f *remote.Fetcher) func(context.Context, db.Conn) error {
		return func(ctx context.Context, _ db.Conn) error {
			u, _, err := f.Download(ctx, remote.Upstream{}, srv.URL+"/lib-1.0.jar", blob.Expect{Size: -1})
			if err == nil {
				u.Discard(ctx)
			}
			return err
		}
	}

	var wg sync.WaitGroup
	start := make(chan struct{})
	for i := range 10 {
		f := nodes[i%2]
		wg.Go(func() {
			<-start
			if i >= 2 {
				time.Sleep(50 * time.Millisecond) // the first two take the lead on their nodes
			}
			if err := f.Once(context.Background(), "repo\x00lib-1.0.jar", notDone, fetchWith(f)); !errors.Is(err, remote.ErrNotFound) {
				t.Errorf("caller %d: %v, want the shared 404", i, err)
			}
		})
	}
	close(start)
	wg.Wait()
	if n := hits.Load(); n != 1 {
		t.Errorf("upstream asked %d times by 10 concurrent callers on 2 nodes, want 1", n)
	}

	// Not cached past the flight.
	if err := nodes[1].Once(context.Background(), "repo\x00lib-1.0.jar", notDone, fetchWith(nodes[1])); !errors.Is(err, remote.ErrNotFound) {
		t.Errorf("later call: %v", err)
	}
	if n := hits.Load(); n != 2 {
		t.Errorf("upstream asked %d times after a later call, want 2: a failure must not be remembered", n)
	}
}

// TestOnceSharesOnlyUpstreamFailures: an error that is not the upstream's answer is not shared with the other
// node, which then fetches for itself.
func TestOnceSharesOnlyUpstreamFailures(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	a, b := remote.NewFetcher(pool, blobs, remote.Options{}), remote.NewFetcher(pool, blobs, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	var calls atomic.Int32
	local := errors.New("local failure")
	fetch := func(context.Context, db.Conn) error {
		if calls.Add(1) == 1 {
			time.Sleep(300 * time.Millisecond)
			return local
		}
		return nil
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- a.Once(context.Background(), "k", notDone, fetch) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errB <- b.Once(context.Background(), "k", notDone, fetch) }()
	ea, eb := <-errA, <-errB
	if calls.Load() != 2 || !errors.Is(ea, local) || eb != nil {
		t.Errorf("fetches = %d, errors = %v, %v; want 2 fetches, the leader's local failure and a success", calls.Load(), ea, eb)
	}
}

// TestOnceSharesFailuresWithAnyText: a failure whose message holds invalid UTF-8 and multibyte text past the
// notification's length limit is still shared with the other node (pg_notify refuses invalid UTF-8).
func TestOnceSharesFailuresWithAnyText(t *testing.T) {
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	a, b := remote.NewFetcher(pool, blobs, remote.Options{}), remote.NewFetcher(pool, blobs, remote.Options{})
	notDone := func(context.Context, db.Conn) (bool, error) { return false, nil }
	var calls atomic.Int32
	fetch := func(context.Context, db.Conn) error {
		calls.Add(1)
		time.Sleep(300 * time.Millisecond)
		return fmt.Errorf("%w: body \xff\xfe %s", remote.ErrUpstream, strings.Repeat("é", 700))
	}
	errA, errB := make(chan error, 1), make(chan error, 1)
	go func() { errA <- a.Once(context.Background(), "k", notDone, fetch) }()
	time.Sleep(100 * time.Millisecond)
	go func() { errB <- b.Once(context.Background(), "k", notDone, fetch) }()
	ea, eb := <-errA, <-errB
	if !errors.Is(ea, remote.ErrUpstream) || !errors.Is(eb, remote.ErrUpstream) || calls.Load() != 1 {
		t.Errorf("fetches = %d, errors = %v, %.80v; want one fetch whose failure both nodes get", calls.Load(), ea, eb)
	}
	if !utf8.ValidString(eb.Error()) {
		t.Errorf("shared error is not valid UTF-8: %q", eb.Error())
	}
}

func TestTruncate(t *testing.T) {
	for _, c := range []struct {
		in   string
		n    int
		want string
	}{{"abc", 5, "abc"}, {"abcdef", 3, "abc…"}, {"aé", 2, "a…"}, {"éé", 3, "é…"}} {
		if got := remote.Truncate(c.in, c.n); got != c.want || !utf8.ValidString(got) {
			t.Errorf("Truncate(%q, %d) = %q, want %q", c.in, c.n, got, c.want)
		}
	}
}
