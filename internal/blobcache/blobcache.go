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
// directory, and Close waits for the cache's background work before it releases the lock.
//
// The cache never follows a symbolic link inside the directory it is given: if its own subdirectories are links,
// Open moves the links aside (not their targets) and makes real directories, and the rebuild removes links rather
// than reading through them.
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
	// oldPrefix names the directories Open moves things into before deleting them in the background: the partial
	// files of an earlier run, and a subdirectory of the cache's that was not a real directory (a symbolic link,
	// say). Earlier versions, which emptied the cache at every start, moved the whole cache there too.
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

// Hooks for tests: checkHook runs before each check of a file found at Open; rebuildStartHook when the rebuild
// starts, and rebuildHook after it has listed the files and before it indexes them; touchHook before a hit sets
// its file's modification time.
var checkHook, rebuildStartHook, rebuildHook, touchHook func()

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
	ctx     context.Context
	cancel  context.CancelFunc
	bg      sync.WaitGroup // the rebuild, the deletion of moved-aside files and the background checks
	closing sync.Once

	mu       sync.Mutex
	closed   bool                     // once set, nothing on disk is changed but a fill's own partial file
	lru      *list.List               // of *entry, most recently used at the front
	entries  map[string]*list.Element // by hex digest
	filling  map[string]bool          // hex digests being filled
	skipped  map[string]found         // files the rebuild left out because their blob was being filled
	used     int64                    // bytes of entries plus space reserved by fills in progress
	reserved int64                    // space reserved by fills in progress
}

type entry struct {
	hex       string
	size      int64
	verified  bool          // false for a file found at Open, until a check of it passes
	checkDone chan struct{} // while a check of the file runs: closed when it ends
	touched   time.Time     // the file's modification time, as last set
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
		ready: make(chan struct{}), ctx: ctx, cancel: cancel, checks: make(chan struct{}, backgroundChecks),
		lru: list.New(), entries: map[string]*list.Element{}, filling: map[string]bool{}, skipped: map[string]found{},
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
	// The partial files go, and so does whatever stands where a directory of the cache's should be but is not a
	// real directory: os.Rename moves a symbolic link itself, never its target.
	if err := os.Rename(c.partial, filepath.Join(old, partialDir)); err != nil && !errors.Is(err, os.ErrNotExist) {
		return fail(fmt.Errorf("blobcache: clear %s: %w", c.partial, err))
	}
	if info, err := os.Lstat(c.dir); err == nil && !info.IsDir() {
		log.Warn("blob cache: its directory is not a real directory (a symbolic link?); moved aside, the cache starts empty",
			"path", c.dir, "mode", info.Mode().String())
		if err := os.Rename(c.dir, filepath.Join(old, entriesDir)); err != nil {
			return fail(fmt.Errorf("blobcache: move %s aside: %w", c.dir, err))
		}
	}
	for _, d := range []string{c.dir, c.partial} {
		if err := os.Mkdir(d, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
			return fail(fmt.Errorf("blobcache: %w", err))
		}
		if info, err := os.Lstat(d); err != nil || !info.IsDir() {
			return fail(fmt.Errorf("blobcache: %s is not a directory", d))
		}
	}
	// Delete what was moved aside now, and anything an earlier run had no time to delete.
	leftovers, _ := filepath.Glob(filepath.Join(dir, oldPrefix+"*"))
	c.bg.Go(func() {
		for _, l := range leftovers {
			if err := removeAll(ctx, l); err != nil && ctx.Err() == nil {
				log.Warn("blob cache: delete an earlier run's files", "path", l, "err", err)
			}
		}
	})
	metrics.BlobCacheBytes.Set(0)
	metrics.BlobCacheEntries.Set(0)
	c.bg.Go(func() { c.rebuild(ctx) })
	return c, nil
}

// removeAll deletes the directory dir and what it holds, one top-level entry at a time so that ctx can stop it.
// Like os.RemoveAll, it removes symbolic links, not what they point to: dir included, if it is one.
func removeAll(ctx context.Context, dir string) error {
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	if !info.IsDir() {
		return os.Remove(dir)
	}
	names, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, n := range names {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if err := os.RemoveAll(filepath.Join(dir, n.Name())); err != nil {
			return err
		}
	}
	return os.RemoveAll(dir)
}

// Ready is closed once the index holds the files found at Open (or Close stopped the rebuild).
func (c *Cache) Ready() <-chan struct{} { return c.ready }

// Close stops the cache's background work, waits for it to end, and releases the lock. Afterwards the cache
// changes nothing on disk (a fill still reading only deletes its own partial file), so another process may take
// the directory over at once. The cache must not be used after Close.
func (c *Cache) Close() error {
	var err error
	c.closing.Do(func() {
		c.mu.Lock()
		c.closed = true
		c.mu.Unlock()
		c.cancel()
		c.bg.Wait()
		err = c.lock.Close()
	})
	return err
}

type found struct {
	hex   string
	size  int64
	mtime time.Time
}

// isHex2 reports whether name could be the subdirectory of a digest: two lowercase hex digits.
func isHex2(name string) bool {
	_, ok := hexOf("sha256:" + name + strings.Repeat("0", 62))
	return len(name) == 2 && ok
}

// remove deletes p, which ReadDir listed with type t: a real directory with what it holds, anything else (a
// symbolic link included) by itself.
func remove(p string, t os.FileMode) {
	if t.IsDir() {
		_ = os.RemoveAll(p)
	} else {
		_ = os.Remove(p)
	}
}

// rebuild indexes the files in place: most recently used (modified) first, unverified. Anything else is deleted,
// without following symbolic links. Files that do not fit under the cap, the oldest first, are deleted too.
func (c *Cache) rebuild(ctx context.Context) {
	defer close(c.ready)
	if rebuildStartHook != nil {
		rebuildStartHook()
	}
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
		// ReadDir's types come from the directory itself: a symbolic link is not a directory here.
		if !sd.IsDir() || !isHex2(sd.Name()) {
			strays++
			remove(sub, sd.Type())
			continue
		}
		names, err := os.ReadDir(sub)
		if err != nil {
			c.log.Warn("blob cache: read a cache directory", "path", sub, "err", err)
			continue
		}
		for _, n := range names {
			p := filepath.Join(sub, n.Name())
			h, ok := hexOf("sha256:" + n.Name())
			var info os.FileInfo
			if ok && n.Type().IsRegular() && h[:2] == sd.Name() {
				info, err = n.Info()
			}
			if info == nil || err != nil || !info.Mode().IsRegular() {
				strays++
				remove(p, n.Type())
				continue
			}
			files = append(files, found{h, info.Size(), info.ModTime()})
		}
	}
	slices.SortFunc(files, func(a, b found) int { return b.mtime.Compare(a.mtime) })
	if rebuildHook != nil {
		rebuildHook()
	}

	c.mu.Lock()
	indexed := 0
	for _, f := range files {
		switch {
		case c.entries[f.hex] != nil: // filled since Open, and newer
		case c.filling[f.hex]:
			// Being filled: the fill's file replaces this one, or, if the fill is abandoned, release indexes it.
			c.skipped[f.hex] = f
		default:
			c.entries[f.hex] = c.lru.PushBack(&entry{hex: f.hex, size: f.size, touched: f.mtime})
			c.used += f.size
			indexed++
		}
	}
	evicted := c.evictOverCapLocked()
	c.updateGauges()
	used := c.used
	c.mu.Unlock()
	// Deleted after unlocking: reads and fills need not wait for the disk. A fill of one of these blobs that
	// committed meanwhile loses its file too; the entry's next read finds no file and drops it.
	for _, p := range evicted {
		_ = os.Remove(p)
	}
	c.log.Info("blob cache: index rebuilt from disk", "entries", indexed-len(evicted), "bytes", used,
		"evicted", len(evicted), "removedStrays", strays, "took", time.Since(start).Round(time.Millisecond))
}

// evictOverCapLocked takes the least recently used entries out of the index until the cache is under its cap, and
// returns their files, for the caller to delete once it has unlocked.
func (c *Cache) evictOverCapLocked() []string {
	var paths []string
	for c.used > c.max && c.lru.Len() > 0 {
		el := c.lru.Back()
		e := el.Value.(*entry)
		c.lru.Remove(el)
		delete(c.entries, e.hex)
		c.used -= e.size
		paths = append(paths, c.path(e.hex))
		metrics.BlobCacheEvictions.Inc()
	}
	return paths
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
// a miss, when the blob is not cached. A file found at Open is checked before it is first served: one whose size or
// content does not match is deleted, and that read is a miss.
func (c *Cache) Get(digest string, size, offset, length int64) (io.ReadCloser, bool) {
	hex, ok := hexOf(digest)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.entries[hex]
	if c.closed {
		ok = false
	}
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
	if ok && !e.verified {
		ok = c.verify(el, hex, size)
	}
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
	if now := time.Now(); now.Sub(e.touched) > touchEvery {
		// For the order of the next start's index; a failure only makes the file look older. Under the lock, so
		// that a closed cache does not touch the directory.
		if touchHook != nil {
			touchHook()
		}
		c.mu.Lock()
		if !c.closed {
			_ = os.Chtimes(c.path(hex), now, now)
			el.Value.(*entry).touched = now
		}
		c.mu.Unlock()
	}
	metrics.BlobCacheRequests.WithLabelValues("hit").Inc()
	if length < 0 {
		length = size - offset
	}
	return &sectionFile{r: io.NewSectionReader(f, offset, length), f: f, c: c, el: el}, true
}

// verify reports whether the file of el, found at Open, may be served, checking it once: a file of up to
// inlineCheckMax by this read, while other reads of it wait for that check; a larger one in the background, the
// reads meanwhile reporting false.
func (c *Cache) verify(el *list.Element, hex string, size int64) bool {
	c.mu.Lock()
	e := el.Value.(*entry)
	switch {
	case e.verified:
		c.mu.Unlock()
		return true
	case c.closed:
		c.mu.Unlock()
		return false
	case e.checkDone != nil: // another read checks it
		// The wait is bounded: an inline check reads one file of at most inlineCheckMax (64 MiB), and Close
		// ends it. It does not follow the request's context, which Get does not have.
		done := e.checkDone
		c.mu.Unlock()
		if size > inlineCheckMax {
			return false
		}
		select {
		case <-done:
		case <-c.ctx.Done():
			return false
		}
		c.mu.Lock()
		defer c.mu.Unlock()
		return e.verified && c.entries[hex] == el
	case size > inlineCheckMax:
		select {
		case c.checks <- struct{}{}:
		default: // every slot taken: a later read starts it
			c.mu.Unlock()
			return false
		}
		e.checkDone = make(chan struct{})
		c.bg.Add(1) // under the lock and before closed is set, so Close waits for it
		c.mu.Unlock()
		go func() {
			defer c.bg.Done()
			defer func() { <-c.checks }()
			c.runCheck(el, hex, size)
		}()
		return false
	default:
		e.checkDone = make(chan struct{})
		c.mu.Unlock()
		return c.runCheck(el, hex, size)
	}
}

// runCheck checks the file of el, whose check this is, and marks it verified, or deletes it and reports false. A
// check that Close stopped changes nothing.
func (c *Cache) runCheck(el *list.Element, hex string, size int64) bool {
	if checkHook != nil {
		checkHook()
	}
	reason := "unreadable"
	if f, err := os.Open(c.path(hex)); err == nil {
		reason = check(c.ctx, f, hex, size)
		_ = f.Close()
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	e := el.Value.(*entry)
	defer close(e.checkDone)
	e.checkDone = nil
	switch {
	case reason == "":
		e.verified = true
		return true
	case reason == "stopped" || c.closed:
		return false
	}
	if c.entries[hex] == el {
		c.removeLocked(el)
	}
	metrics.BlobCacheDiscarded.WithLabelValues(reason).Inc()
	c.log.Warn("blob cache: discarded a file that does not match its blob", "digest", "sha256:"+hex, "reason", reason)
	return false
}

// check reads f, which should hold size bytes with the sha256 hex, and returns why it does not ("size", "digest"
// or "unreadable"), "stopped" if ctx ended first, or "" if it does.
func check(ctx context.Context, f *os.File, hexDigest string, size int64) string {
	info, err := f.Stat()
	if err != nil {
		return "unreadable"
	}
	if info.Size() != size {
		return "size"
	}
	h := sha256.New()
	n, err := io.Copy(h, ctxReader{ctx, io.NewSectionReader(f, 0, size)})
	switch {
	case ctx.Err() != nil:
		return "stopped"
	case err != nil:
		return "unreadable"
	case n != size:
		return "size"
	case hex.EncodeToString(h.Sum(nil)) != hexDigest:
		return "digest"
	}
	return ""
}

// ctxReader stops reading once its context ends.
type ctxReader struct {
	ctx context.Context
	r   io.Reader
}

func (r ctxReader) Read(p []byte) (int, error) {
	if err := r.ctx.Err(); err != nil {
		return 0, err
	}
	return r.r.Read(p)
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

// removeLocked takes el out of the index and deletes its file, unless the cache is closed: then the directory may
// already be another process's.
func (c *Cache) removeLocked(el *list.Element) {
	e := el.Value.(*entry)
	c.lru.Remove(el)
	delete(c.entries, e.hex)
	c.used -= e.size
	if !c.closed {
		if err := os.Remove(c.path(e.hex)); err != nil && !errors.Is(err, os.ErrNotExist) {
			c.log.Warn("blob cache: remove entry", "digest", "sha256:"+e.hex, "err", err)
		}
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
	if c.closed || size > c.max-c.reserved || c.filling[hex] || c.entries[hex] != nil {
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

// release gives back the space a fill reserved, which did not end in the cache. If the rebuild left out the
// blob's file because of this fill, it is indexed now.
func (c *Cache) release(hex string, size int64) {
	c.mu.Lock()
	delete(c.filling, hex)
	c.used -= size
	c.reserved -= size
	var evicted []string
	if f, ok := c.skipped[hex]; ok {
		delete(c.skipped, hex)
		if !c.closed && c.entries[hex] == nil {
			c.entries[hex] = c.lru.PushBack(&entry{hex: hex, size: f.size, touched: f.mtime})
			c.used += f.size
			evicted = c.evictOverCapLocked()
		}
	}
	// Deleted under the lock, which is rare here (a skipped file pushing the cache over its cap), so that a
	// closed cache does not touch the directory.
	if !c.closed {
		for _, p := range evicted {
			_ = os.Remove(p)
		}
	}
	c.updateGauges()
	c.mu.Unlock()
}

// realDir makes sure dir, a subdirectory of the cache directory, is a real directory: whatever else is there (a
// symbolic link, which a fill may meet before the rebuild has removed it) is removed, not followed.
func realDir(dir string) error {
	info, err := os.Lstat(dir)
	switch {
	case err == nil && info.IsDir():
		return nil
	case err == nil:
		if err := os.Remove(dir); err != nil {
			return err
		}
	case !errors.Is(err, os.ErrNotExist):
		return err
	}
	if err := os.Mkdir(dir, 0o750); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	if info, err := os.Lstat(dir); err != nil || !info.IsDir() {
		return fmt.Errorf("%s is not a directory", dir)
	}
	return nil
}

// commit moves a verified partial file into place and records the entry under the space reserved for it. Once the
// cache is closed it deletes the file instead.
func (c *Cache) commit(hex, tmp string, size int64) {
	c.mu.Lock()
	closed := c.closed
	var err error
	if !closed {
		// Under the lock, so that Close cannot release the directory between the check and the rename.
		dst := c.path(hex)
		if err = realDir(filepath.Dir(dst)); err == nil {
			err = os.Rename(tmp, dst)
		}
	}
	if closed || err != nil {
		c.mu.Unlock()
		if err != nil {
			c.log.Warn("blob cache: store entry", "digest", "sha256:"+hex, "err", err)
		}
		_ = os.Remove(tmp)
		c.release(hex, size)
		return
	}
	defer c.mu.Unlock()
	delete(c.filling, hex)
	delete(c.skipped, hex) // the file just renamed replaced it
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
