// SPDX-License-Identifier: Apache-2.0

// Package blobcache is an optional per-node disk cache of hot blobs in front of the object store: least recently
// used entries are evicted to keep it under a size cap.
//
// Blobs are content-addressed and immutable, so a cached copy can never go stale and every node can cache
// independently. A blob enters the cache only after it was read in full from the object store and its sha256 and
// size matched; full reads of a cached blob verify it again as they stream (blob.Store does), range reads do not. A
// read error drops the entry.
//
// The cache is kept across restarts. A file is written under a temporary name and renamed into place only once it
// is complete and verified, and the temporary names are deleted at every start, so only complete files are ever
// found in place. They are not synced, though, so after a crash of the machine one may hold less, or other, data
// than its name says. Open therefore rebuilds the index from the files in the background (the node serves
// meanwhile, the files not yet indexed being misses), oldest modification time first out when they do not fit under
// the cap, and marks every file found unverified: before it is first served, its size is checked and its content
// hashed (by that read, or in the background for a large file, the reads meanwhile being misses), and a file that
// does not match is deleted, so that read goes to the object store. A lock file keeps two processes from using one
// directory.
package blobcache

import (
	"container/list"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// Subdirectories of the cache directory. Only these are ever cleared, never the directory itself.
const (
	entriesDir = "stashyard-blob-cache"
	partialDir = "stashyard-blob-cache-partial"
	// oldPrefix names the directories files are moved to before they are deleted: an earlier run's partial files,
	// and the whole cache of versions that did not keep it across restarts.
	oldPrefix = "stashyard-blob-cache-old-"
	// lockName is the lock file, held while the cache is open.
	lockName = "stashyard-blob-cache.lock"
	// touchEvery is how often at most a hit sets its file's modification time, which orders the files when the
	// index is rebuilt at the next start.
	touchEvery = time.Minute
	// backgroundChecks is how many files larger than inlineCheckMax are checked at once.
	backgroundChecks = 2
)

// inlineCheckMax is the largest file found at Open that its first read checks before it is served; a larger one is
// checked in the background meanwhile, and that read is a miss, so a client is not kept waiting for a large hash.
// A variable for tests.
var inlineCheckMax int64 = 64 << 20

// ErrLocked is returned by Open when another process holds the directory's lock file.
var ErrLocked = errors.New("blobcache: the directory is in use by another process (its lock file is held)")

// Cache is a size-capped LRU of verified blobs on local disk. It is safe for concurrent use.
type Cache struct {
	dir     string
	partial string
	max     int64
	log     *slog.Logger
	lock    io.Closer
	checks  chan struct{} // a slot per background check
	ready   chan struct{} // closed once the index is rebuilt from the files found at Open
	cancel  context.CancelFunc
	closing sync.Once

	mu       sync.Mutex
	lru      *list.List               // of *entry, most recently used at the front
	entries  map[string]*list.Element // by hex digest
	filling  map[string]bool          // hex digests being filled
	used     int64                    // bytes of entries plus space reserved by fills in progress
	reserved int64                    // space reserved by fills in progress
}

type entry struct {
	hex      string
	size     int64
	verified bool      // false for a file found at Open, until its first read checks it
	checking bool      // a background check of the file is running
	touched  time.Time // the file's modification time, as last set
}

// Open opens the cache under dir holding at most maxBytes, taking the directory's lock file: ErrLocked if another
// process holds it. Partial files an earlier run left are moved aside at once and deleted in the background, and
// the index of the complete ones is rebuilt in the background (Ready), so a large cache does not delay the start.
// Close releases the lock.
func Open(dir string, maxBytes int64, log *slog.Logger) (*Cache, error) {
	if dir == "" || maxBytes <= 0 {
		return nil, errors.New("blobcache: a directory and a positive size are required")
	}
	ctx, cancel := context.WithCancel(context.Background())
	c := &Cache{
		dir: filepath.Join(dir, entriesDir), partial: filepath.Join(dir, partialDir), max: maxBytes, log: log,
		ready: make(chan struct{}), cancel: cancel, checks: make(chan struct{}, backgroundChecks),
		lru: list.New(), entries: map[string]*list.Element{}, filling: map[string]bool{},
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		cancel()
		return nil, fmt.Errorf("blobcache: %w", err)
	}
	lock, err := lockDir(filepath.Join(dir, lockName))
	if err != nil {
		cancel()
		return nil, err
	}
	c.lock = lock
	fail := func(err error) (*Cache, error) {
		cancel()
		_ = lock.Close()
		return nil, err
	}
	old, err := os.MkdirTemp(dir, oldPrefix)
	if err != nil {
		return fail(fmt.Errorf("blobcache: %w", err))
	}
	if err := os.Rename(c.partial, filepath.Join(old, partialDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("blobcache: clear %s: %w", c.partial, err))
	}
	for _, d := range []string{c.dir, c.partial} {
		if err := os.MkdirAll(d, 0o750); err != nil {
			return fail(fmt.Errorf("blobcache: %w", err))
		}
	}
	// Delete this run's partial files, and anything an earlier run had no time to delete.
	leftovers, _ := filepath.Glob(filepath.Join(dir, oldPrefix+"*"))
	go func() {
		for _, l := range leftovers {
			if err := os.RemoveAll(l); err != nil {
				log.Warn("blob cache: delete an earlier run's files", "path", l, "err", err)
			}
		}
	}()
	metrics.BlobCacheBytes.Set(0)
	metrics.BlobCacheEntries.Set(0)
	go c.rebuild(ctx)
	return c, nil
}

// Ready is closed once the index holds the files found at Open (or Close stopped the rebuild).
func (c *Cache) Ready() <-chan struct{} { return c.ready }

// Close stops the rebuild if it is still running and releases the lock. The cache must not be used after.
func (c *Cache) Close() error {
	var err error
	c.closing.Do(func() {
		c.cancel()
		<-c.ready
		err = c.lock.Close()
	})
	return err
}

type found struct {
	hex   string
	size  int64
	mtime time.Time
}

// rebuild indexes the files in place: most recently used (modified) first, unverified. Other files are deleted.
// Files that do not fit under the cap, the oldest first, are deleted too.
func (c *Cache) rebuild(ctx context.Context) {
	defer close(c.ready)
	start := time.Now()
	var files []found
	strays := 0
	subdirs, err := os.ReadDir(c.dir)
	if err != nil {
		c.log.Warn("blob cache: read the cache directory; earlier entries are not used", "err", err)
		return
	}
	for _, sd := range subdirs {
		if ctx.Err() != nil {
			return
		}
		sub := filepath.Join(c.dir, sd.Name())
		if !sd.IsDir() || len(sd.Name()) != 2 {
			strays++
			_ = os.RemoveAll(sub)
			continue
		}
		names, err := os.ReadDir(sub)
		if err != nil {
			c.log.Warn("blob cache: read a cache directory", "path", sub, "err", err)
			continue
		}
		for _, n := range names {
			p := filepath.Join(sub, n.Name())
			info, err := n.Info()
			h, ok := hexOf("sha256:" + n.Name())
			if err != nil || !ok || h[:2] != sd.Name() || !info.Mode().IsRegular() {
				strays++
				_ = os.RemoveAll(p)
				continue
			}
			files = append(files, found{h, info.Size(), info.ModTime()})
		}
	}
	slices.SortFunc(files, func(a, b found) int { return b.mtime.Compare(a.mtime) })

	c.mu.Lock()
	defer c.mu.Unlock()
	indexed, evicted := 0, 0
	for _, f := range files {
		// A blob filled since Open is already indexed, and newer.
		if c.entries[f.hex] != nil || c.filling[f.hex] {
			continue
		}
		c.entries[f.hex] = c.lru.PushBack(&entry{hex: f.hex, size: f.size, touched: f.mtime})
		c.used += f.size
		indexed++
	}
	for c.used > c.max && c.lru.Len() > 0 {
		c.removeLocked(c.lru.Back())
		metrics.BlobCacheEvictions.Inc()
		evicted++
	}
	c.updateGauges()
	c.log.Info("blob cache: index rebuilt from disk", "entries", indexed-evicted, "bytes", c.used,
		"evicted", evicted, "removedStrays", strays, "took", time.Since(start).Round(time.Millisecond))
}

func hexOf(digest string) (string, bool) {
	h, ok := strings.CutPrefix(digest, "sha256:")
	if !ok || len(h) != 64 {
		return "", false
	}
	for _, c := range h {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return "", false
		}
	}
	return h, true
}

func (c *Cache) path(hex string) string { return filepath.Join(c.dir, hex[:2], hex) }

// Get opens a cached blob of the given size from offset; length < 0 reads to the end. It reports false, counting
// a miss, when the blob is not cached. A file found at Open is checked on its first read: one whose size or content
// does not match is deleted, and that read is a miss.
func (c *Cache) Get(digest string, size, offset, length int64) (io.ReadCloser, bool) {
	hex, ok := hexOf(digest)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.entries[hex]
	var e entry
	if ok {
		if el.Value.(*entry).size != size {
			// A file cut short (or grown) since it was written; or, for content-addressed blobs, nothing else.
			c.removeLocked(el)
			metrics.BlobCacheDiscarded.WithLabelValues("size").Inc()
			c.log.Warn("blob cache: discarded a file of the wrong size", "digest", digest)
			ok = false
		} else {
			c.lru.MoveToFront(el)
			e = *el.Value.(*entry)
		}
	}
	c.mu.Unlock()
	if !ok {
		metrics.BlobCacheRequests.WithLabelValues("miss").Inc()
		return nil, false
	}
	// An eviction may remove the file after this; the open descriptor keeps reading it.
	f, err := os.Open(c.path(hex))
	if err != nil {
		c.drop(el)
		metrics.BlobCacheRequests.WithLabelValues("miss").Inc()
		return nil, false
	}
	if !e.verified && size > inlineCheckMax {
		c.checkInBackground(el, f, hex, size)
		metrics.BlobCacheRequests.WithLabelValues("miss").Inc()
		return nil, false
	}
	if !e.verified && !c.checked(el, f, hex, size) {
		_ = f.Close()
		metrics.BlobCacheRequests.WithLabelValues("miss").Inc()
		return nil, false
	}
	if now := time.Now(); now.Sub(e.touched) > touchEvery {
		// For the order of the next start's index; a failure only makes the file look older.
		_ = os.Chtimes(c.path(hex), now, now)
		c.mu.Lock()
		el.Value.(*entry).touched = now
		c.mu.Unlock()
	}
	metrics.BlobCacheRequests.WithLabelValues("hit").Inc()
	if length < 0 {
		length = size - offset
	}
	return &sectionFile{r: io.NewSectionReader(f, offset, length), f: f, c: c, el: el}, true
}

// checked checks the file of el, open as f, and marks it verified; or deletes it, and reports false.
func (c *Cache) checked(el *list.Element, f *os.File, hex string, size int64) bool {
	if reason := check(f, hex, size); reason != "" {
		c.drop(el)
		metrics.BlobCacheDiscarded.WithLabelValues(reason).Inc()
		c.log.Warn("blob cache: discarded a file that does not match its blob", "digest", "sha256:"+hex, "reason", reason)
		return false
	}
	c.mu.Lock()
	el.Value.(*entry).verified = true
	c.mu.Unlock()
	return true
}

// checkInBackground checks the file of el, open as f, unless a check of it runs or every check slot is taken (a
// later read tries again). It closes f.
func (c *Cache) checkInBackground(el *list.Element, f *os.File, hex string, size int64) {
	c.mu.Lock()
	e := el.Value.(*entry)
	start := !e.checking
	if start {
		select {
		case c.checks <- struct{}{}:
			e.checking = true
		default:
			start = false
		}
	}
	c.mu.Unlock()
	if !start {
		_ = f.Close()
		return
	}
	go func() {
		defer func() { <-c.checks }()
		c.checked(el, f, hex, size)
		_ = f.Close()
		c.mu.Lock()
		e.checking = false
		c.mu.Unlock()
	}()
}

// check reads f, which should hold size bytes with the sha256 hex, and returns why it does not ("size", "digest"
// or "unreadable"), or "" if it does.
func check(f *os.File, hexDigest string, size int64) string {
	info, err := f.Stat()
	if err != nil {
		return "unreadable"
	}
	if info.Size() != size {
		return "size"
	}
	h := sha256.New()
	n, err := io.Copy(h, io.NewSectionReader(f, 0, size))
	switch {
	case err != nil:
		return "unreadable"
	case n != size:
		return "size"
	case hex.EncodeToString(h.Sum(nil)) != hexDigest:
		return "digest"
	}
	return ""
}

// sectionFile reads a cached file. A read error other than the end drops the entry: the disk cannot be trusted for
// it, and the next read goes to the object store.
type sectionFile struct {
	r  io.Reader
	f  *os.File
	c  *Cache
	el *list.Element
}

func (s *sectionFile) Read(p []byte) (int, error) {
	n, err := s.r.Read(p)
	if err != nil && !errors.Is(err, io.EOF) {
		s.c.drop(s.el)
		metrics.BlobCacheDiscarded.WithLabelValues("unreadable").Inc()
	}
	return n, err
}

func (s *sectionFile) Close() error { return s.f.Close() }

// drop removes el if it is still the entry of its blob, not one filled again since.
func (c *Cache) drop(el *list.Element) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if cur, ok := c.entries[el.Value.(*entry).hex]; ok && cur == el {
		c.removeLocked(el)
	}
}

// Remove drops a blob from the cache, for example after a cached copy failed verification.
func (c *Cache) Remove(digest string) {
	hex, ok := hexOf(digest)
	if !ok {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if el, ok := c.entries[hex]; ok {
		c.removeLocked(el)
	}
}

func (c *Cache) removeLocked(el *list.Element) {
	e := el.Value.(*entry)
	c.lru.Remove(el)
	delete(c.entries, e.hex)
	c.used -= e.size
	if err := os.Remove(c.path(e.hex)); err != nil && !errors.Is(err, os.ErrNotExist) {
		c.log.Warn("blob cache: remove entry", "digest", "sha256:"+e.hex, "err", err)
	}
	c.updateGauges()
}

func (c *Cache) updateGauges() {
	metrics.BlobCacheBytes.Set(float64(c.used))
	metrics.BlobCacheEntries.Set(float64(len(c.entries)))
}

// reserve makes room for size bytes by evicting least recently used entries, and reserves it for a fill. It
// fails when the blob is already cached or being filled, or cannot fit beside the fills in progress: then nothing
// is evicted.
func (c *Cache) reserve(hex string, size int64) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if size > c.max-c.reserved || c.filling[hex] || c.entries[hex] != nil {
		return false
	}
	for c.used+size > c.max {
		// Entries hold used-reserved bytes, more than this needs, so the list is not empty.
		c.removeLocked(c.lru.Back())
		metrics.BlobCacheEvictions.Inc()
	}
	c.used += size
	c.reserved += size
	c.filling[hex] = true
	return true
}

// Fill returns a reader that passes src through and, if src is read to the end and its content matches digest
// and size, adds it to the cache. Only one fill of a digest runs at a time: other callers get src unchanged, as do
// blobs larger than the cache. Closing the reader before the end discards the partial copy.
func (c *Cache) Fill(digest string, size int64, src io.ReadCloser) io.ReadCloser {
	hex, ok := hexOf(digest)
	if !ok || !c.reserve(hex, size) {
		return src
	}
	f, err := os.CreateTemp(c.partial, hex+"-*")
	if err != nil {
		c.log.Warn("blob cache: create file", "err", err)
		c.release(hex, size)
		return src
	}
	return &filler{c: c, src: src, f: f, hex: hex, size: size, h: sha256.New()}
}

func (c *Cache) release(hex string, size int64) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.filling, hex)
	c.used -= size
	c.reserved -= size
	c.updateGauges()
}

// commit moves a verified partial file into place and records the entry under the space reserved for it.
func (c *Cache) commit(hex, tmp string, size int64) {
	dst := c.path(hex)
	err := os.MkdirAll(filepath.Dir(dst), 0o750)
	if err == nil {
		err = os.Rename(tmp, dst)
	}
	if err != nil {
		c.log.Warn("blob cache: store entry", "digest", "sha256:"+hex, "err", err)
		_ = os.Remove(tmp)
		c.release(hex, size)
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.filling, hex)
	c.reserved -= size
	c.entries[hex] = c.lru.PushFront(&entry{hex: hex, size: size, verified: true, touched: time.Now()})
	c.updateGauges()
}

type filler struct {
	c    *Cache
	src  io.ReadCloser
	f    *os.File // nil once committed or abandoned
	hex  string
	size int64
	h    hash.Hash
	n    int64
}

func (w *filler) Read(p []byte) (int, error) {
	n, err := w.src.Read(p)
	if w.f != nil && n > 0 {
		w.h.Write(p[:n])
		w.n += int64(n)
		if _, werr := w.f.Write(p[:n]); werr != nil || w.n > w.size {
			w.abandon()
		}
	}
	if w.f != nil && errors.Is(err, io.EOF) {
		w.finish()
	}
	return n, err
}

// finish adds the copy to the cache if it is complete and matches the digest.
func (w *filler) finish() {
	f := w.f
	w.f = nil
	tmp := f.Name()
	ok := w.n == w.size && hex.EncodeToString(w.h.Sum(nil)) == w.hex
	if cerr := f.Close(); cerr != nil || !ok {
		_ = os.Remove(tmp)
		w.c.release(w.hex, w.size)
		return
	}
	w.c.commit(w.hex, tmp, w.size)
}

func (w *filler) abandon() {
	if w.f == nil {
		return
	}
	_ = w.f.Close()
	_ = os.Remove(w.f.Name())
	w.f = nil
	w.c.release(w.hex, w.size)
}

func (w *filler) Close() error {
	w.abandon()
	return w.src.Close()
}
