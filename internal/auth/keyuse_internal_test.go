// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"fmt"
	"slices"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
)

func TestKeyUseNetwork(t *testing.T) {
	o := KeyUseOptions{}
	o.defaults()
	for in, want := range map[string]string{
		"192.0.2.77":           "192.0.2.0/24",
		"::ffff:192.0.2.77":    "192.0.2.0/24",
		"2001:db8:1:2:3:4:5:6": "2001:db8:1:2::/64",
		"[2001:db8::1]:443":    "2001:db8::/64",
		"192.0.2.77:8080":      "192.0.2.0/24",
		"fe80::1%eth0":         "fe80::/64",
		"not an address":       "not an address",
		"":                     "",
	} {
		if got := o.Network(in); got != want {
			t.Errorf("Network(%q) = %q, want %q", in, got, want)
		}
	}
	o.IPv4Prefix, o.IPv6Prefix = 32, 128
	if got := o.Network("192.0.2.77"); got != "192.0.2.77/32" {
		t.Errorf("/32 = %q", got)
	}
}

func TestKeyUseObserve(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	k := newKeyUseTracker(KeyUseOptions{IdleAfter: 30 * 24 * time.Hour, NewNetwork: true}, nil, nil, t.Logf)
	k.now = func() time.Time { return now }
	recent := now.Add(-time.Hour)
	tok := &iam.Token{ID: 1, LastUsedAt: &recent, KnownNetworks: []string{"192.0.2.0/24"}}

	// The first use on a node writes; the same network again within the interval does not.
	if u := k.observe(tok, "dev", "192.0.2.10"); u == nil || len(u.reasons) != 0 {
		t.Fatalf("first observe = %+v", u)
	}
	if u := k.observe(tok, "dev", "192.0.2.99"); u != nil {
		t.Errorf("same network within the interval = %+v", u)
	}
	// Another network writes at once and is a change.
	u := k.observe(tok, "dev", "198.51.100.7")
	if u == nil || !slices.Equal(u.reasons, []string{iam.UseNewNetwork}) || u.network != "198.51.100.0/24" {
		t.Errorf("new network = %+v", u)
	}
	// After the interval, the same network writes again, as an ordinary use.
	now = now.Add(2 * time.Minute)
	if u := k.observe(tok, "dev", "198.51.100.7"); u == nil {
		t.Error("after the interval: no write")
	}
	// A key without known networks (never used) is not a change.
	fresh := &iam.Token{ID: 2}
	if u := k.observe(fresh, "dev", "203.0.113.5"); u == nil || len(u.reasons) != 0 {
		t.Errorf("first use of a key = %+v", u)
	}
	// Idle for longer than IdleAfter.
	old := now.Add(-40 * 24 * time.Hour)
	idle := &iam.Token{ID: 3, LastUsedAt: &old, KnownNetworks: []string{"192.0.2.0/24"}}
	if u := k.observe(idle, "dev", "192.0.2.1"); u == nil || !slices.Equal(u.reasons, []string{iam.UseIdle}) {
		t.Errorf("idle = %+v", u)
	}
	// Turned off, neither is a change.
	off := newKeyUseTracker(KeyUseOptions{}, nil, nil, t.Logf)
	off.now = k.now
	if u := off.observe(&iam.Token{ID: 4, LastUsedAt: &old, KnownNetworks: []string{"10.0.0.0/24"}}, "dev", "192.0.2.1"); u == nil || len(u.reasons) != 0 {
		t.Errorf("off = %+v", u)
	}
	// A key alternating between networks it was recently recorded from (dual-stack, NAT pools) writes once per
	// network per interval, not on every switch.
	alt := &iam.Token{ID: 5, LastUsedAt: &recent, KnownNetworks: []string{"192.0.2.0/24", "2001:db8::/64"}}
	writes := 0
	for i := range 100 {
		ip := "192.0.2.10"
		if i%2 == 1 {
			ip = "2001:db8::10"
		}
		if k.observe(alt, "dev", ip) != nil {
			writes++
		}
	}
	if writes != 2 {
		t.Errorf("alternating networks: %d writes, want 2", writes)
	}
	// At most recentNetworks per key.
	for i := range 10 {
		k.observe(alt, "dev", fmt.Sprintf("10.0.%d.1", i))
	}
	if n := len(k.seen[alt.ID]); n != recentNetworks {
		t.Errorf("remembered %d networks, want %d", n, recentNetworks)
	}
	// Stale entries are swept, so the map stays bounded by the keys used within an interval.
	now = now.Add(time.Hour)
	k.observe(&iam.Token{ID: 99}, "dev", "192.0.2.1")
	if len(k.seen) != 1 {
		t.Errorf("after sweep: %d entries", len(k.seen))
	}
}

// BenchmarkKeyUseObserve measures what recording key use adds to a request authenticated by a key, in the common
// case of a key already recorded from the same network within the interval: no write, no goroutine. "writes"
// reports the share of calls that would write.
func BenchmarkKeyUseObserve(b *testing.B) {
	for _, keys := range []int{1, 1000} {
		b.Run(fmt.Sprintf("keys=%d", keys), func(b *testing.B) {
			k := newKeyUseTracker(KeyUseOptions{IdleAfter: 30 * 24 * time.Hour, NewNetwork: true}, nil, nil, b.Logf)
			now := time.Now()
			toks := make([]*iam.Token, keys)
			for i := range toks {
				toks[i] = &iam.Token{ID: int64(i + 1), LastUsedAt: &now, KnownNetworks: []string{"192.0.2.0/24"}}
			}
			var writes atomic.Int64
			var n atomic.Int64
			b.ReportAllocs()
			b.ResetTimer()
			b.RunParallel(func(pb *testing.PB) {
				for pb.Next() {
					i := n.Add(1)
					if k.observe(toks[i%int64(keys)], "dev", "192.0.2.10") != nil {
						writes.Add(1)
					}
				}
			})
			b.ReportMetric(float64(writes.Load())/float64(b.N), "writes/op")
		})
	}
}
