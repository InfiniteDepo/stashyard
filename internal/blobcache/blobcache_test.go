// SPDX-License-Identifier: Apache-2.0

package blobcache

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

var discard = slog.New(slog.DiscardHandler)

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func open(t *testing.T, max int64) (*Cache, string) {
	t.Helper()
	dir := t.TempDir()
	return reopen(t, dir, max), dir
}

// reopen opens the cache in dir, as a node starting again does, and waits until its index is rebuilt.
func reopen(t *testing.T, dir string, max int64) *Cache {
	t.Helper()
	c, err := Open(dir, max, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	select {
	case <-c.Ready():
	case <-time.After(10 * time.Second):
		t.Fatal("the index was not rebuilt")
	}
	return c
}

// fill reads content through a fill to the end, as a full download does.
func fill(t *testing.T, c *Cache, d string, content []byte) {
	t.Helper()
	rc := c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(content)))
	b, err := io.ReadAll(rc)
	if err != nil || !bytes.Equal(b, content) {
		t.Fatalf("fill passed through %q, %v", b, err)
	}
	_ = rc.Close()
}

func get(t *testing.T, c *Cache, d string, size, off, n int64) ([]byte, bool) {
	t.Helper()
	rc, ok := c.Get(d, size, off, n)
	if !ok {
		return nil, false
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b, true
}

func TestFillThenHit(t *testing.T) {
	c, _ := open(t, 1<<20)
	content := []byte("0123456789")
	d := digest(content)
	hits := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("hit"))
	misses := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("miss"))

	if _, ok := get(t, c, d, 10, 0, -1); ok {
		t.Fatal("hit before fill")
	}
	fill(t, c, d, content)
	if b, ok := get(t, c, d, 10, 0, -1); !ok || string(b) != "0123456789" {
		t.Fatalf("full read = %q, %v", b, ok)
	}
	if b, ok := get(t, c, d, 10, 3, 4); !ok || string(b) != "3456" {
		t.Fatalf("range read = %q, %v", b, ok)
	}
	if b, ok := get(t, c, d, 10, 7, -1); !ok || string(b) != "789" {
		t.Fatalf("read to end = %q, %v", b, ok)
	}
	// A size that does not match the entry is not trusted.
	if _, ok := get(t, c, d, 11, 0, -1); ok {
		t.Error("hit with a different size")
	}
	if got := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("hit")) - hits; got != 3 {
		t.Errorf("hits = %v, want 3", got)
	}
	if got := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("miss")) - misses; got != 2 {
		t.Errorf("misses = %v, want 2", got)
	}
}

func TestFillVerifiesDigestAndSize(t *testing.T) {
	c, dir := open(t, 1<<20)
	content := []byte("expected content")
	d := digest(content)

	fill(t, c, d, []byte("tampered content")) // same size, wrong bytes
	if _, ok := get(t, c, d, int64(len(content)), 0, -1); ok {
		t.Error("content with the wrong digest was cached")
	}
	rc := c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(content[:5])))
	_, _ = io.ReadAll(rc)
	_ = rc.Close()
	if _, ok := get(t, c, d, int64(len(content)), 0, -1); ok {
		t.Error("short content was cached")
	}
	rc = c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(append(content, 'x'))))
	_, _ = io.ReadAll(rc)
	_ = rc.Close()
	if _, ok := get(t, c, d, int64(len(content)), 0, -1); ok {
		t.Error("long content was cached")
	}
	if c.used != 0 || len(c.filling) != 0 {
		t.Errorf("failed fills left used=%d filling=%v", c.used, c.filling)
	}
	if left, _ := os.ReadDir(filepath.Join(dir, partialDir)); len(left) != 0 {
		t.Errorf("failed fills left %d partial files", len(left))
	}
	// The real content still fills.
	fill(t, c, d, content)
	if b, ok := get(t, c, d, int64(len(content)), 0, -1); !ok || !bytes.Equal(b, content) {
		t.Errorf("after a good fill: %q, %v", b, ok)
	}
}

func TestAbandonedFillIsDiscarded(t *testing.T) {
	c, dir := open(t, 1<<20)
	content := bytes.Repeat([]byte("abcdefgh"), 1024)
	d := digest(content)
	rc := c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(content)))
	if _, err := rc.Read(make([]byte, 100)); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close() // the client went away
	if _, ok := get(t, c, d, int64(len(content)), 0, -1); ok {
		t.Error("partial fill was cached")
	}
	if left, _ := os.ReadDir(filepath.Join(dir, partialDir)); len(left) != 0 {
		t.Errorf("abandoned fill left %d partial files", len(left))
	}
	if c.used != 0 {
		t.Errorf("abandoned fill kept %d bytes reserved", c.used)
	}
}

func TestEvictsLeastRecentlyUsedUnderCap(t *testing.T) {
	c, _ := open(t, 30)
	blob := func(ch byte) []byte { return bytes.Repeat([]byte{ch}, 10) }
	a, b, cc, dd := blob('a'), blob('b'), blob('c'), blob('d')
	evictions := testutil.ToFloat64(metrics.BlobCacheEvictions)

	fill(t, c, digest(a), a)
	fill(t, c, digest(b), b)
	fill(t, c, digest(cc), cc)
	get(t, c, digest(a), 10, 0, -1) // a is now more recent than b
	fill(t, c, digest(dd), dd)      // evicts b

	for _, x := range []struct {
		content []byte
		want    bool
	}{{a, true}, {b, false}, {cc, true}, {dd, true}} {
		if _, ok := get(t, c, digest(x.content), 10, 0, -1); ok != x.want {
			t.Errorf("%c cached = %v, want %v", x.content[0], ok, x.want)
		}
	}
	if c.used > 30 {
		t.Errorf("used %d bytes, cap 30", c.used)
	}
	if got := testutil.ToFloat64(metrics.BlobCacheEvictions) - evictions; got != 1 {
		t.Errorf("evictions = %v, want 1", got)
	}
	if _, err := os.Stat(c.path(digest(b)[7:])); !os.IsNotExist(err) {
		t.Errorf("evicted file still on disk: %v", err)
	}
	// A blob larger than the cache is passed through and never cached.
	big := bytes.Repeat([]byte("z"), 31)
	fill(t, c, digest(big), big)
	if _, ok := get(t, c, digest(big), 31, 0, -1); ok {
		t.Error("blob larger than the cache was cached")
	}
	if _, ok := get(t, c, digest(a), 10, 0, -1); !ok {
		t.Error("a blob too large to cache evicted others")
	}
}

func TestEvictedWhileReading(t *testing.T) {
	c, _ := open(t, 10)
	a, b := []byte("aaaaaaaaaa"), []byte("bbbbbbbbbb")
	fill(t, c, digest(a), a)
	rc, ok := c.Get(digest(a), 10, 0, -1)
	if !ok {
		t.Fatal("miss")
	}
	fill(t, c, digest(b), b) // evicts a while it is open
	got, err := io.ReadAll(rc)
	_ = rc.Close()
	if err != nil || !bytes.Equal(got, a) {
		t.Errorf("read of an evicted entry = %q, %v", got, err)
	}
}

func TestConcurrentFillsOfOneBlob(t *testing.T) {
	c, _ := open(t, 1<<20)
	content := bytes.Repeat([]byte("0123456789abcdef"), 4096)
	d := digest(content)

	// The first fill is in progress: others pass through and do not fill.
	first := c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(content)))
	if _, ok := first.(*filler); !ok {
		t.Fatal("first fill did not start")
	}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			src := io.NopCloser(bytes.NewReader(content))
			rc := c.Fill(d, int64(len(content)), src)
			if rc != src {
				t.Error("a second concurrent fill started")
			}
			b, _ := io.ReadAll(rc)
			if !bytes.Equal(b, content) {
				t.Error("pass-through read differs")
			}
		})
	}
	wg.Wait()
	if b, _ := io.ReadAll(first); !bytes.Equal(b, content) {
		t.Fatal("first fill read differs")
	}
	_ = first.Close()
	if b, ok := get(t, c, d, int64(len(content)), 0, -1); !ok || !bytes.Equal(b, content) {
		t.Error("blob not cached after the fill finished")
	}
	if c.used != int64(len(content)) {
		t.Errorf("used = %d, want %d", c.used, len(content))
	}
	// Racing fills and reads of many blobs keep the accounting straight (run with -race).
	wg = sync.WaitGroup{}
	for i := range 32 {
		wg.Go(func() {
			x := bytes.Repeat([]byte{byte(i % 8)}, 1000+i%8)
			fill(t, c, digest(x), x)
			if b, ok := get(t, c, digest(x), int64(len(x)), 0, -1); ok && !bytes.Equal(b, x) {
				t.Error("cached read differs")
			}
		})
	}
	wg.Wait()
	if len(c.filling) != 0 {
		t.Errorf("fills left in progress: %v", c.filling)
	}
	var sum int64
	for _, el := range c.entries {
		sum += el.Value.(*entry).size
	}
	if sum != c.used {
		t.Errorf("entries hold %d bytes, used says %d", sum, c.used)
	}
}

// TestRestartKeepsEntries: complete entries survive a restart and are hits once the index is rebuilt; partial
// files and files that are not entries are deleted; files outside the cache's own directories are left alone.
func TestRestartKeepsEntries(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	content := []byte("kept across a restart")
	d := digest(content)
	fill(t, c, d, content)
	partial := filepath.Join(dir, partialDir, "leftover")
	stray := filepath.Join(dir, entriesDir, "ab", "not-a-digest")
	other := filepath.Join(dir, "not-ours")
	for _, p := range []string{partial, stray, other} {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("half"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	// An earlier version moved the whole cache aside at every start.
	earlier := filepath.Join(dir, oldPrefix+"123")
	if err := os.MkdirAll(earlier, 0o750); err != nil {
		t.Fatal(err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}

	hits := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("hit"))
	c = reopen(t, dir, 1<<20)
	if c.used != int64(len(content)) || len(c.entries) != 1 {
		t.Errorf("index after restart: %d bytes, %d entries", c.used, len(c.entries))
	}
	for range 2 { // the first read verifies the file, the second does not need to
		if b, ok := get(t, c, d, int64(len(content)), 0, -1); !ok || !bytes.Equal(b, content) {
			t.Fatalf("after restart: %q, %v", b, ok)
		}
	}
	if b, ok := get(t, c, d, int64(len(content)), 5, 7); !ok || string(b) != "across " {
		t.Errorf("range after restart: %q, %v", b, ok)
	}
	if got := testutil.ToFloat64(metrics.BlobCacheRequests.WithLabelValues("hit")) - hits; got != 3 {
		t.Errorf("%v hits after restart, want 3", got)
	}
	for _, p := range []string{partial, stray} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s survived a restart: %v", p, err)
		}
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a file the cache does not own was removed: %v", err)
	}
	// Moved-aside files are deleted in the background.
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		left, _ := filepath.Glob(filepath.Join(dir, oldPrefix+"*"))
		if len(left) == 0 {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("earlier runs' files left: %v", left)
		}
	}
}

// TestRestartNeverServesBadFiles: after a restart, a file cut short, or one of the right size whose content is not
// the blob's, is deleted on its first read, which is a miss (the caller reads the object store). Range reads of an
// unchecked file are checked too.
func TestRestartNeverServesBadFiles(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	short, flipped := bytes.Repeat([]byte("s"), 1000), bytes.Repeat([]byte("f"), 1000)
	fill(t, c, digest(short), short)
	fill(t, c, digest(flipped), flipped)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	shortPath, flippedPath := c.path(digest(short)[7:]), c.path(digest(flipped)[7:])
	if err := os.Truncate(shortPath, 500); err != nil {
		t.Fatal(err)
	}
	bad := bytes.Clone(flipped)
	bad[999] = 'x'
	if err := os.WriteFile(flippedPath, bad, 0o600); err != nil {
		t.Fatal(err)
	}

	sizeBad := testutil.ToFloat64(metrics.BlobCacheDiscarded.WithLabelValues("size"))
	digestBad := testutil.ToFloat64(metrics.BlobCacheDiscarded.WithLabelValues("digest"))
	c = reopen(t, dir, 1<<20)
	if _, ok := get(t, c, digest(short), 1000, 0, 10); ok {
		t.Error("a file cut short was served")
	}
	if _, ok := get(t, c, digest(flipped), 1000, 990, -1); ok {
		t.Error("a file with other content was served")
	}
	for _, p := range []string{shortPath, flippedPath} {
		if _, err := os.Stat(p); !os.IsNotExist(err) {
			t.Errorf("%s was not deleted: %v", p, err)
		}
	}
	if c.used != 0 || len(c.entries) != 0 {
		t.Errorf("index after discarding: %d bytes, %d entries", c.used, len(c.entries))
	}
	if testutil.ToFloat64(metrics.BlobCacheDiscarded.WithLabelValues("size")) != sizeBad+1 ||
		testutil.ToFloat64(metrics.BlobCacheDiscarded.WithLabelValues("digest")) != digestBad+1 {
		t.Error("discards not counted by reason")
	}
	// The next full read fills the cache again.
	fill(t, c, digest(flipped), flipped)
	if b, ok := get(t, c, digest(flipped), 1000, 0, -1); !ok || !bytes.Equal(b, flipped) {
		t.Errorf("refilled: %v", ok)
	}
}

// TestRestartChecksLargeFilesInBackground: a file kept from before a restart that is larger than inlineCheckMax is
// a miss on its first read, checked in the background, and a hit once checked; a bad one is deleted.
func TestRestartChecksLargeFilesInBackground(t *testing.T) {
	defer func(old int64) { inlineCheckMax = old }(inlineCheckMax)
	inlineCheckMax = 100
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	good, bad := bytes.Repeat([]byte("g"), 1000), bytes.Repeat([]byte("b"), 1000)
	fill(t, c, digest(good), good)
	fill(t, c, digest(bad), bad)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(c.path(digest(bad)[7:]), bytes.Repeat([]byte("x"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}

	c = reopen(t, dir, 1<<20)
	for _, b := range [][]byte{good, bad} {
		if _, ok := get(t, c, digest(b), 1000, 0, -1); ok {
			t.Errorf("%c: served before it was checked", b[0])
		}
	}
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		got, ok := get(t, c, digest(good), 1000, 0, -1)
		if ok {
			if !bytes.Equal(got, good) {
				t.Fatalf("good: %q", got)
			}
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the good file was never served")
		}
	}
	for start := time.Now(); ; time.Sleep(5 * time.Millisecond) {
		if _, err := os.Stat(c.path(digest(bad)[7:])); os.IsNotExist(err) {
			break
		}
		if time.Since(start) > 10*time.Second {
			t.Fatal("the bad file was not deleted")
		}
	}
	if _, ok := get(t, c, digest(bad), 1000, 0, -1); ok {
		t.Error("the bad file was served")
	}
}

// TestRestartWithSmallerCap: files that no longer fit under a lowered cap are deleted at start, those least
// recently used (oldest modification time) first.
func TestRestartWithSmallerCap(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	var blobs [][]byte
	for i := range 4 {
		b := bytes.Repeat([]byte{byte('a' + i)}, 100)
		blobs = append(blobs, b)
		fill(t, c, digest(b), b)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Used in the order 2, 0, 3, 1 (1 most recently).
	base := time.Now().Add(-time.Hour)
	for rank, i := range []int{2, 0, 3, 1} {
		ts := base.Add(time.Duration(rank) * time.Minute)
		if err := os.Chtimes(c.path(digest(blobs[i])[7:]), ts, ts); err != nil {
			t.Fatal(err)
		}
	}

	c = reopen(t, dir, 250)
	if c.used != 200 || len(c.entries) != 2 {
		t.Fatalf("index: %d bytes, %d entries, want 200 and 2", c.used, len(c.entries))
	}
	for i, want := range []bool{false, true, false, true} {
		_, err := os.Stat(c.path(digest(blobs[i])[7:]))
		if kept := err == nil; kept != want {
			t.Errorf("blob %d kept %v, want %v", i, kept, want)
		}
	}
	// A hit makes a file the most recently used, on disk too: the next start keeps it over a newer one.
	if _, ok := get(t, c, digest(blobs[3]), 100, 0, -1); !ok {
		t.Fatal("blob 3 not cached")
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c = reopen(t, dir, 150)
	if _, ok := get(t, c, digest(blobs[3]), 100, 0, -1); !ok {
		t.Error("the most recently read blob was evicted at start")
	}
	if _, err := os.Stat(c.path(digest(blobs[1])[7:])); !os.IsNotExist(err) {
		t.Errorf("the less recently used blob was kept: %v", err)
	}
}

// TestLockFile: a second cache on the same directory is refused while the first is open, and allowed after.
func TestLockFile(t *testing.T) {
	c, dir := open(t, 1<<20)
	if _, err := Open(dir, 1<<20, discard); !errors.Is(err, ErrLocked) {
		t.Fatalf("second Open: %v, want ErrLocked", err)
	}
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	reopen(t, dir, 1<<20)
}

// TestFillDuringRebuild: a blob filled before the index is rebuilt keeps its newer entry; the rebuild adds the
// other files behind it.
func TestFillDuringRebuild(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	a, b := []byte("first blob"), []byte("second blob")
	fill(t, c, digest(a), a)
	fill(t, c, digest(b), b)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	c, err := Open(dir, 1<<20, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	fill(t, c, digest(a), a) // may run before or after the rebuild
	<-c.Ready()
	if c.used != int64(len(a)+len(b)) || len(c.entries) != 2 || c.lru.Len() != 2 {
		t.Errorf("index: %d bytes, %d entries, %d in the list", c.used, len(c.entries), c.lru.Len())
	}
	for _, x := range [][]byte{a, b} {
		if got, ok := get(t, c, digest(x), int64(len(x)), 0, -1); !ok || !bytes.Equal(got, x) {
			t.Errorf("%q: %q, %v", x, got, ok)
		}
	}
}

func TestOpenValidates(t *testing.T) {
	if _, err := Open("", 10, discard); err == nil {
		t.Error("empty dir accepted")
	}
	if _, err := Open(t.TempDir(), 0, discard); err == nil {
		t.Error("zero size accepted")
	}
	c, _ := open(t, 10)
	if _, ok := c.Get("sha256:../../etc", 1, 0, -1); ok {
		t.Error("malformed digest hit")
	}
	src := io.NopCloser(bytes.NewReader(nil))
	if c.Fill("sha256:../x", 0, src) != src {
		t.Error("malformed digest filled")
	}
}

// TestFillsInProgressDoNotEvict: space held by fills in progress cannot be won by evicting entries, so a fill that
// cannot fit beside them evicts nothing.
func TestFillsInProgressDoNotEvict(t *testing.T) {
	c, _ := open(t, 100)
	small := bytes.Repeat([]byte("s"), 15)
	fill(t, c, digest(small), small)
	big := bytes.Repeat([]byte("b"), 80)
	inFlight := c.Fill(digest(big), 80, io.NopCloser(bytes.NewReader(big))) // not read yet: its 80 bytes are reserved
	mid := bytes.Repeat([]byte("m"), 30)
	fill(t, c, digest(mid), mid) // cannot fit beside the 80: passed through, not cached
	if _, ok := get(t, c, digest(small), 15, 0, -1); !ok {
		t.Error("an entry was evicted for a fill that could not fit")
	}
	if _, ok := get(t, c, digest(mid), 30, 0, -1); ok {
		t.Error("the 30-byte blob was cached over the reservation")
	}
	if _, err := io.ReadAll(inFlight); err != nil {
		t.Fatal(err)
	}
	_ = inFlight.Close()
	if _, ok := get(t, c, digest(big), 80, 0, -1); !ok {
		t.Error("the fill in progress was not cached")
	}
	if c.reserved != 0 || c.used != 95 {
		t.Errorf("reserved %d, used %d", c.reserved, c.used)
	}
}

// TestReadErrorDropsEntry: a cached file that cannot be read is dropped, so the next read goes to the object store.
func TestReadErrorDropsEntry(t *testing.T) {
	c, _ := open(t, 100)
	b := []byte("content")
	fill(t, c, digest(b), b)
	rc, ok := c.Get(digest(b), int64(len(b)), 0, -1)
	if !ok {
		t.Fatal("not cached")
	}
	_ = rc.(*sectionFile).f.Close() // reads now fail, as on a disk error
	if _, err := io.ReadAll(rc); err == nil {
		t.Fatal("read of a closed file succeeded")
	}
	if _, ok := get(t, c, digest(b), int64(len(b)), 0, -1); ok {
		t.Error("an unreadable entry was kept")
	}
	// Dropping a stale element never removes the entry filled again since.
	fill(t, c, digest(b), b)
	c.drop(rc.(*sectionFile).el)
	if _, ok := get(t, c, digest(b), int64(len(b)), 0, -1); !ok {
		t.Error("a stale drop removed the new entry")
	}
}

// symlink links name to target, or skips the test where the system does not allow it.
func symlink(t *testing.T, target, name string) {
	t.Helper()
	if err := os.Symlink(target, name); err != nil {
		t.Skipf("no symbolic links here: %v", err)
	}
}

// victims fills dir with files a cache might take for its own: a stray file, a digest-named subdirectory holding a
// file that is not a digest, and a non-hex two-character subdirectory. It returns their paths.
func victims(t *testing.T, dir string) []string {
	t.Helper()
	paths := []string{filepath.Join(dir, "keep.txt"), filepath.Join(dir, "ab", "keep.txt"), filepath.Join(dir, "zz", "keep.txt")}
	for _, p := range paths {
		if err := os.MkdirAll(filepath.Dir(p), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("not the cache's"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return paths
}

func waitNoLeftovers(t *testing.T, dir string) {
	t.Helper()
	for start := time.Now(); ; time.Sleep(10 * time.Millisecond) {
		left, _ := filepath.Glob(filepath.Join(dir, oldPrefix+"*"))
		if len(left) == 0 {
			return
		}
		if time.Since(start) > 10*time.Second {
			t.Fatalf("moved-aside files left: %v", left)
		}
	}
}

// TestSymlinkedDirectoriesAreNotFollowed: a cache directory or partial directory that is a symbolic link is moved
// aside as a link, and nothing in its target is read or deleted.
func TestSymlinkedDirectoriesAreNotFollowed(t *testing.T) {
	for _, sub := range []string{entriesDir, partialDir} {
		t.Run(sub, func(t *testing.T) {
			dir, target := t.TempDir(), t.TempDir()
			paths := victims(t, target)
			symlink(t, target, filepath.Join(dir, sub))
			c := reopen(t, dir, 1<<20)
			waitNoLeftovers(t, dir) // the link moved aside is deleted in the background
			if err := c.Close(); err != nil {
				t.Fatal(err)
			}
			for _, p := range paths {
				if _, err := os.Stat(p); err != nil {
					t.Errorf("%s in the link's target: %v", p, err)
				}
			}
			info, err := os.Lstat(filepath.Join(dir, sub))
			if err != nil || !info.IsDir() {
				t.Errorf("%s is not a real directory now: %v, %v", sub, info, err)
			}
		})
	}
}

// TestRebuildRemovesLinksNotTargets: inside the cache directory, symbolic links (to a directory, or named as an
// entry) are removed themselves, their targets left alone; a non-hex two-character subdirectory is removed whole.
func TestRebuildRemovesLinksNotTargets(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	paths := victims(t, target)
	c := reopen(t, dir, 1<<20)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	entries := filepath.Join(dir, entriesDir)
	symlink(t, target, filepath.Join(entries, "cd"))
	d := digest([]byte("linked"))
	if err := os.MkdirAll(filepath.Join(entries, d[7:9]), 0o750); err != nil {
		t.Fatal(err)
	}
	symlink(t, paths[0], filepath.Join(entries, d[7:9], d[7:]))
	if err := os.MkdirAll(filepath.Join(entries, "zz"), 0o750); err != nil {
		t.Fatal(err)
	}

	c = reopen(t, dir, 1<<20)
	if len(c.entries) != 0 {
		t.Errorf("%d entries from links", len(c.entries))
	}
	for _, p := range []string{filepath.Join(entries, "cd"), filepath.Join(entries, d[7:9], d[7:]), filepath.Join(entries, "zz")} {
		if _, err := os.Lstat(p); !os.IsNotExist(err) {
			t.Errorf("%s left: %v", p, err)
		}
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s in a link's target: %v", p, err)
		}
	}
}

// TestCloseWaitsForBackgroundChecks: Close does not release the lock while a background check runs, and a check
// that Close stopped deletes nothing, so the next process finds the file as it was.
func TestCloseWaitsForBackgroundChecks(t *testing.T) {
	defer func(old int64) { inlineCheckMax = old }(inlineCheckMax)
	inlineCheckMax = 100
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	content := bytes.Repeat([]byte("c"), 1000)
	d := digest(content)
	fill(t, c, d, content)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	// Bad content: a check that ran to the end would delete the file.
	if err := os.WriteFile(c.path(d[7:]), bytes.Repeat([]byte("x"), 1000), 0o600); err != nil {
		t.Fatal(err)
	}

	started, release := make(chan struct{}), make(chan struct{})
	checkHook = func() { close(started); <-release }
	defer func() { checkHook = nil }()
	c = reopen(t, dir, 1<<20)
	if _, ok := get(t, c, d, 1000, 0, -1); ok {
		t.Fatal("served before it was checked")
	}
	<-started
	closed := make(chan error)
	go func() { closed <- c.Close() }()
	select {
	case err := <-closed:
		t.Fatalf("Close returned (%v) while a check ran", err)
	case <-time.After(100 * time.Millisecond):
	}
	close(release)
	if err := <-closed; err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(c.path(d[7:])); err != nil {
		t.Errorf("a check stopped by Close deleted the file: %v", err)
	}
	checkHook = nil
	reopen(t, dir, 1<<20) // the lock was released
}

// TestCloseLeavesTheDirectoryAlone: after Close, a fill that ends does not put its file in place, and dropping an
// entry does not delete its file.
func TestCloseLeavesTheDirectoryAlone(t *testing.T) {
	c, _ := open(t, 1<<20)
	kept, late := []byte("kept"), []byte("filled late")
	fill(t, c, digest(kept), kept)
	rc := c.Fill(digest(late), int64(len(late)), io.NopCloser(bytes.NewReader(late)))
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	if _, err := io.ReadAll(rc); err != nil {
		t.Fatal(err)
	}
	_ = rc.Close()
	c.Remove(digest(kept))
	if _, err := os.Stat(c.path(digest(late)[7:])); !os.IsNotExist(err) {
		t.Errorf("a fill ended after Close put its file in place: %v", err)
	}
	if _, err := os.Stat(c.path(digest(kept)[7:])); err != nil {
		t.Errorf("Remove after Close deleted the file: %v", err)
	}
	if left, _ := os.ReadDir(c.partial); len(left) != 0 {
		t.Errorf("partial files left: %d", len(left))
	}
}

// TestOneCheckPerFile: concurrent first reads of a file found at Open check it once; all of them are served.
func TestOneCheckPerFile(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	content := bytes.Repeat([]byte("o"), 1<<16)
	d := digest(content)
	fill(t, c, d, content)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	var checks atomic.Int32
	gate := make(chan struct{})
	checkHook = func() { checks.Add(1); <-gate }
	defer func() { checkHook = nil }()
	c = reopen(t, dir, 1<<20)
	var wg sync.WaitGroup
	var served atomic.Int32
	for range 8 {
		wg.Go(func() {
			if rc, ok := c.Get(d, int64(len(content)), 0, -1); ok {
				b, err := io.ReadAll(rc)
				_ = rc.Close()
				if err == nil && bytes.Equal(b, content) {
					served.Add(1)
				}
			}
		})
	}
	time.Sleep(50 * time.Millisecond) // the readers queue behind the first one's check
	close(gate)
	wg.Wait()
	if checks.Load() != 1 || served.Load() != 8 {
		t.Errorf("%d checks, %d of 8 served", checks.Load(), served.Load())
	}
}

// TestAbandonedFillIndexesSkippedFile: a file the rebuild left out because its blob was being filled is indexed
// when that fill is abandoned.
func TestAbandonedFillIndexesSkippedFile(t *testing.T) {
	dir := t.TempDir()
	c := reopen(t, dir, 1<<20)
	content := []byte("kept, then filled again")
	d := digest(content)
	fill(t, c, d, content)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	listed, proceed := make(chan struct{}), make(chan struct{})
	rebuildHook = func() { close(listed); <-proceed }
	defer func() { rebuildHook = nil }()
	c, err := Open(dir, 1<<20, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	<-listed
	rc := c.Fill(d, int64(len(content)), io.NopCloser(bytes.NewReader(content)))
	if _, ok := rc.(*filler); !ok {
		t.Fatal("no fill started")
	}
	close(proceed)
	<-c.Ready()
	if len(c.entries) != 0 {
		t.Fatal("indexed while its blob was being filled")
	}
	_ = rc.Close() // abandoned before the end
	if got, ok := get(t, c, d, int64(len(content)), 0, -1); !ok || !bytes.Equal(got, content) {
		t.Errorf("after the fill was abandoned: %q, %v", got, ok)
	}
}

// TestMovedAsideLinkIsNotFollowed: a symbolic link named like a moved-aside directory is removed itself; its
// target's files survive.
func TestMovedAsideLinkIsNotFollowed(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	paths := victims(t, target)
	symlink(t, target, filepath.Join(dir, oldPrefix+"x"))
	c := reopen(t, dir, 1<<20)
	waitNoLeftovers(t, dir) // the background deletion is done
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		if _, err := os.Stat(p); err != nil {
			t.Errorf("%s in the link's target: %v", p, err)
		}
	}
}

// TestFillReplacesLinkedSubdirectory: a fill that ends before the rebuild has removed a symbolic link standing for
// its blob's subdirectory replaces the link with a real directory, and writes nothing into the link's target.
func TestFillReplacesLinkedSubdirectory(t *testing.T) {
	dir, target := t.TempDir(), t.TempDir()
	c := reopen(t, dir, 1<<20)
	if err := c.Close(); err != nil {
		t.Fatal(err)
	}
	content := []byte("filled through a link?")
	d := digest(content)
	symlink(t, target, filepath.Join(dir, entriesDir, d[7:9]))

	started, proceed := make(chan struct{}), make(chan struct{})
	rebuildStartHook = func() { close(started); <-proceed }
	defer func() { rebuildStartHook = nil }()
	c, err := Open(dir, 1<<20, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	<-started // the rebuild has not removed the link yet
	fill(t, c, d, content)
	close(proceed)
	<-c.Ready()

	if left, _ := os.ReadDir(target); len(left) != 0 {
		t.Errorf("the fill wrote into the link's target: %d files", len(left))
	}
	info, err := os.Lstat(filepath.Join(dir, entriesDir, d[7:9]))
	if err != nil || !info.IsDir() {
		t.Fatalf("the subdirectory is not a real directory: %v, %v", info, err)
	}
	if got, ok := get(t, c, d, int64(len(content)), 0, -1); !ok || !bytes.Equal(got, content) {
		t.Errorf("filled blob: %q, %v", got, ok)
	}
}

// TestClosedCacheDoesNotTouchFiles: a hit that Close overtakes does not set its file's modification time.
func TestClosedCacheDoesNotTouchFiles(t *testing.T) {
	c, _ := open(t, 1<<20)
	content := []byte("touched?")
	d := digest(content)
	fill(t, c, d, content)
	old := time.Now().Add(-time.Hour).Truncate(time.Second)
	if err := os.Chtimes(c.path(d[7:]), old, old); err != nil {
		t.Fatal(err)
	}
	c.mu.Lock()
	c.entries[d[7:]].Value.(*entry).touched = old
	c.mu.Unlock()
	touchHook = func() { _ = c.Close() } // after the hit was found, before its file is touched
	defer func() { touchHook = nil }()
	_, _ = get(t, c, d, int64(len(content)), 0, -1)
	if info, err := os.Stat(c.path(d[7:])); err != nil || !info.ModTime().Equal(old) {
		t.Errorf("modification time after Close: %v, %v", info.ModTime(), err)
	}
}
