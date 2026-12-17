// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"fmt"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
)

func TestCredCache(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCredCache(time.Minute, 3)
	c.now = func() time.Time { return now }
	c.put("ann", "pw", &iam.User{ID: 1}, MethodPassword)
	if e, ok := c.get("ann", "pw"); !ok || e.userID != 1 || e.method != MethodPassword {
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
		c.put(fmt.Sprint("u", i), "pw", &iam.User{ID: int64(i)}, MethodPassword)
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
	off.put("a", "b", &iam.User{ID: 1}, "")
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

func TestCredCacheCase(t *testing.T) {
	c := newCredCache(time.Minute, 10)
	c.put("Ann", "pw", &iam.User{ID: 1}, MethodPassword)
	c.put("ANN", "pw", &iam.User{ID: 1}, MethodPassword)
	if _, ok := c.get("ann", "pw"); !ok || c.len() != 1 {
		t.Fatalf("case variants: %d entries, want one shared", c.len())
	}
	if _, ok := c.get("ann", "PW"); ok {
		t.Fatal("the password matched in another case")
	}
}

func TestCredCacheDirectoryTTL(t *testing.T) {
	now := time.Unix(1000, 0)
	c := newCredCache(5*time.Minute, 10)
	c.now = func() time.Time { return now }
	c.put("dir", "pw", &iam.User{ID: 1}, MethodLDAP)
	c.put("local", "pw", &iam.User{ID: 2}, MethodPassword)
	now = now.Add(directoryCacheTTL)
	if _, ok := c.get("dir", "pw"); ok {
		t.Error("a directory user's entry outlived the directory cache's TTL")
	}
	if _, ok := c.get("local", "pw"); !ok {
		t.Error("a local user's entry expired with the directory's TTL")
	}
}
