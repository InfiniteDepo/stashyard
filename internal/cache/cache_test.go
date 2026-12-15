// SPDX-License-Identifier: Apache-2.0

package cache

import (
	"testing"
	"time"
)

func TestCache(t *testing.T) {
	c := New[int](time.Minute)
	now := time.Unix(1000, 0)
	c.now = func() time.Time { return now }

	if _, ok := c.Get("a"); ok {
		t.Error("empty cache hit")
	}
	c.Set("a", 1)
	c.Set("b", 2)
	if v, ok := c.Get("a"); !ok || v != 1 {
		t.Errorf("Get a = %v %v", v, ok)
	}
	c.Delete("a")
	if _, ok := c.Get("a"); ok {
		t.Error("deleted key still present")
	}
	now = now.Add(2 * time.Minute)
	if _, ok := c.Get("b"); ok {
		t.Error("expired key still present")
	}
	c.SetTTL(time.Hour)
	c.Set("d", 4)
	now = now.Add(30 * time.Minute)
	if _, ok := c.Get("d"); !ok {
		t.Error("an entry stored after SetTTL expired at the old lifetime")
	}
	c.Set("c", 3)
	c.Clear()
	if c.Len() != 0 {
		t.Errorf("Len after Clear = %d", c.Len())
	}
}
