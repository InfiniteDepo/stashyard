// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"fmt"
	"testing"
	"time"
)

func TestCredCache(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCredCache(time.Minute, 3)
	c.now = func() time.Time { return now }
	c.put("ann", "pw", 1, MethodPassword, "v1")
	if e, ok := c.get("ann", "pw"); !ok || e.userID != 1 || e.version != "v1" {
		t.Fatalf("hit: %+v %v", e, ok)
	}
	for _, miss := range [][2]string{{"ann", "pw2"}, {"ann2", "pw"}, {"annp", "w"}, {"", "annpw"}} {
		if _, ok := c.get(miss[0], miss[1]); ok {
			t.Errorf("%q/%q hit ann's entry", miss[0], miss[1])
		}
	}
	now = now.Add(time.Minute)
	if _, ok := c.get("ann", "pw"); ok || c.len() != 0 {
		t.Fatal("an expired entry was used or kept")
	}
	for i := range 5 { // bounded, least recently used out first
		c.put(fmt.Sprint("u", i), "pw", int64(i), MethodPassword, "")
		if i == 2 {
			c.get("u0", "pw")
		}
	}
	if c.len() != 3 {
		t.Fatalf("%d entries, want 3", c.len())
	}
	if _, ok := c.get("u0", "pw"); !ok {
		t.Error("the recently used entry was evicted")
	}
	if _, ok := c.get("u1", "pw"); ok {
		t.Error("the least recently used entry was kept")
	}
	c.clear()
	if c.len() != 0 {
		t.Fatal("clear kept entries")
	}
	if newCredCache(0, 10) != nil || newCredCache(time.Minute, 0) != nil {
		t.Fatal("a cache with no TTL or size")
	}
	var off *credCache
	off.put("a", "b", 1, "", "")
	if _, ok := off.get("a", "b"); ok {
		t.Fatal("a nil cache remembered")
	}
}

// The HMAC key is per process: two caches never agree on a key, so an entry means nothing outside its process.
func TestCredCacheKeyed(t *testing.T) {
	a, b := newCredCache(time.Minute, 1), newCredCache(time.Minute, 1)
	if a.hash("ann", "pw") == b.hash("ann", "pw") {
		t.Fatal("two caches share a key")
	}
}

func TestCredCacheLead(t *testing.T) {
	c := newCredCache(time.Minute, 10)
	finish, running := c.lead("ann", "pw")
	if running != nil {
		t.Fatal("the first caller was told to wait")
	}
	_, wait := c.lead("ann", "pw")
	if wait == nil {
		t.Fatal("a second caller was not told to wait")
	}
	if other, r := c.lead("ann", "other"); r != nil {
		t.Fatal("other credentials wait")
	} else {
		other()
	}
	finish()
	finish()
	select {
	case <-wait:
	default:
		t.Fatal("waiters not released")
	}
	if again, r := c.lead("ann", "pw"); r != nil {
		t.Fatal("a finished check still running")
	} else {
		again()
	}
}
