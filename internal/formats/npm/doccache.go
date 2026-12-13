// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"container/list"
	"sync"
)

// docCacheBytes bounds the parsed upstream packuments a node keeps, counted by the size of their JSON (the parsed
// form takes more memory than that).
const docCacheBytes = 64 << 20

// docCache keeps parsed upstream packuments by the digest of their stored JSON, so a cached packument is read and
// parsed once per node rather than on every request. A digest names content, so an entry can never be stale: a
// refreshed packument is stored under a new digest and parsed again, and the old entry ages out. Least recently
// used entries are evicted past maxBytes. The documents it returns are shared and must not be modified.
type docCache struct {
	mu       sync.Mutex
	maxBytes int64
	bytes    int64
	order    *list.List // of *docEntry, most recently used first
	entries  map[string]*list.Element
}

type docEntry struct {
	digest string
	size   int64
	doc    *upstreamDoc
}

func newDocCache(maxBytes int64) *docCache {
	return &docCache{maxBytes: maxBytes, order: list.New(), entries: map[string]*list.Element{}}
}

// get returns the parsed packument stored as digest (size bytes of JSON), calling load to read and parse it when
// the cache does not hold it. Concurrent misses of one digest may each load it; the result is the same.
func (c *docCache) get(digest string, size int64, load func() (*upstreamDoc, error)) (*upstreamDoc, error) {
	c.mu.Lock()
	if e, ok := c.entries[digest]; ok {
		c.order.MoveToFront(e)
		doc := e.Value.(*docEntry).doc
		c.mu.Unlock()
		return doc, nil
	}
	c.mu.Unlock()
	doc, err := load()
	if err != nil || size > c.maxBytes {
		return doc, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if _, ok := c.entries[digest]; !ok {
		c.entries[digest] = c.order.PushFront(&docEntry{digest: digest, size: size, doc: doc})
		c.bytes += size
	}
	for c.bytes > c.maxBytes {
		old := c.order.Back()
		e := old.Value.(*docEntry)
		c.order.Remove(old)
		delete(c.entries, e.digest)
		c.bytes -= e.size
	}
	return doc, nil
}
