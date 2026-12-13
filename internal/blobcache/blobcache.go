// SPDX-License-Identifier: Apache-2.0

// Package blobcache is an optional per-node disk cache of hot blobs in front of the object store: least recently
// used entries are evicted to keep it under a size cap.
//
// Blobs are content-addressed and immutable, so a cached copy can never go stale and every node can cache
// independently. A blob enters the cache only after it was read in full from the object store and its sha256 and
// size matched; full reads of a cached blob verify it again as they stream (blob.Store does), range reads do not. A
// read error drops the entry. The cache starts empty
// on every start, so a crash can never leave a half-written or unverified file to be served.
package blobcache

import (
	"container/list"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// Subdirectories of the cache directory. Only these are ever cleared, never the directory itself.
const (
	entriesDir = "stashyard-blob-cache"
	partialDir = "stashyard-blob-cache-partial"
	// oldPrefix names the directories an earlier run's files are moved to before they are deleted.
	oldPrefix = "stashyard-blob-cache-old-"
)

// Cache is a size-capped LRU of verified blobs on local disk. It is safe for concurrent use.
type Cache struct {
	dir     string
	partial string
	max     int64
	log     *slog.Logger

	mu       sync.Mutex
	lru      *list.List               // of *entry, most recently used at the front
	entries  map[string]*list.Element // by hex digest
	filling  map[string]bool          // hex digests being filled
	used     int64                    // bytes of entries plus space reserved by fills in progress
	reserved int64                    // space reserved by fills in progress
}

type entry struct {
	hex  string
	size int64
}

// Open prepares a cache under dir holding at most maxBytes. What an earlier run left in the cache's own
// subdirectories of dir is moved aside at once and deleted in the background, so a large cache does not delay the
// start.
func Open(dir string, maxBytes int64, log *slog.Logger) (*Cache, error) {
	if dir == "" || maxBytes <= 0 {
		return nil, errors.New("blobcache: a directory and a positive size are required")
	}
	c := &Cache{
		dir: filepath.Join(dir, entriesDir), partial: filepath.Join(dir, partialDir), max: maxBytes, log: log,
		lru: list.New(), entries: map[string]*list.Element{}, filling: map[string]bool{},
	}
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return nil, fmt.Errorf("blobcache: %w", err)
	}
	old, err := os.MkdirTemp(dir, oldPrefix)
	if err != nil {
		return nil, fmt.Errorf("blobcache: %w", err)
	}
	for _, d := range []string{c.dir, c.partial} {
		if err := os.Rename(d, filepath.Join(old, filepath.Base(d))); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("blobcache: clear %s: %w", d, err)
		}
		if err := os.MkdirAll(d, 0o750); err != nil {
			return nil, fmt.Errorf("blobcache: %w", err)
		}
	}
	// Delete this run's leftovers, and any an earlier run had no time to delete.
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
	return c, nil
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
// a miss, when the blob is not cached.
func (c *Cache) Get(digest string, size, offset, length int64) (io.ReadCloser, bool) {
	hex, ok := hexOf(digest)
	if !ok {
		return nil, false
	}
	c.mu.Lock()
	el, ok := c.entries[hex]
	if ok {
		if el.Value.(*entry).size != size {
			// Cannot happen for content-addressed blobs; do not trust the entry.
			c.removeLocked(el)
			ok = false
		} else {
			c.lru.MoveToFront(el)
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
	metrics.BlobCacheRequests.WithLabelValues("hit").Inc()
	if length < 0 {
		length = size - offset
	}
	return &sectionFile{r: io.NewSectionReader(f, offset, length), f: f, c: c, el: el}, true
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
	c.entries[hex] = c.lru.PushFront(&entry{hex: hex, size: size})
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
