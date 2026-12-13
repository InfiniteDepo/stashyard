// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"errors"
	"testing"
)

func TestDocCache(t *testing.T) {
	c := newDocCache(100)
	loads := map[string]int{}
	get := func(digest string, size int64) *upstreamDoc {
		t.Helper()
		doc, err := c.get(digest, size, func() (*upstreamDoc, error) {
			loads[digest]++
			return &upstreamDoc{Name: digest}, nil
		})
		if err != nil || doc.Name != digest {
			t.Fatalf("get %s: %v %v", digest, doc, err)
		}
		return doc
	}

	// A packument is parsed once; later requests share the parsed document.
	a := get("sha256:a", 40)
	if get("sha256:a", 40) != a || loads["sha256:a"] != 1 {
		t.Fatalf("sha256:a loaded %d times, want 1", loads["sha256:a"])
	}
	// A refreshed packument has a new digest, so it is parsed again: nothing stale is served.
	get("sha256:b", 40)
	if loads["sha256:b"] != 1 {
		t.Fatalf("sha256:b loaded %d times", loads["sha256:b"])
	}
	// Past the byte bound the least recently used entry goes: a was used after b, so b is evicted.
	get("sha256:a", 40)
	get("sha256:c", 40)
	get("sha256:a", 40)
	get("sha256:b", 40)
	if loads["sha256:a"] != 1 || loads["sha256:b"] != 2 || loads["sha256:c"] != 1 {
		t.Fatalf("loads %v, want a once, b twice (evicted), c once", loads)
	}
	if c.bytes > c.maxBytes || len(c.entries) != c.order.Len() {
		t.Fatalf("cache holds %d bytes in %d entries (%d in order), bound %d", c.bytes, len(c.entries), c.order.Len(), c.maxBytes)
	}

	// A document larger than the whole cache is returned but not kept.
	get("sha256:big", 200)
	get("sha256:big", 200)
	if loads["sha256:big"] != 2 {
		t.Fatalf("sha256:big loaded %d times, want 2 (not cached)", loads["sha256:big"])
	}

	// Errors are not cached.
	boom := errors.New("unreadable")
	if _, err := c.get("sha256:bad", 10, func() (*upstreamDoc, error) { return nil, boom }); !errors.Is(err, boom) {
		t.Fatalf("err %v", err)
	}
	if _, ok := c.entries["sha256:bad"]; ok {
		t.Fatal("a failed load was cached")
	}
}
