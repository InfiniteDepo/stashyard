// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"context"
	"errors"
	"net/netip"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(2, 3)
	l.now = func() time.Time { return now }
	for i := range 3 {
		if ok, _ := l.Allow("a"); !ok {
			t.Fatalf("request %d of the burst refused", i+1)
		}
	}
	if ok, wait := l.Allow("a"); ok || wait != 500*time.Millisecond {
		t.Fatalf("past the burst: %v, wait %s", ok, wait)
	}
	if ok, _ := l.Allow("b"); !ok {
		t.Fatal("b shares a's bucket")
	}
	now = now.Add(500 * time.Millisecond)
	if ok, _ := l.Allow("a"); !ok {
		t.Fatal("refilled token refused")
	}
	now = now.Add(10 * time.Second) // a and b are full again: dropped
	l.Allow("c")
	if _, ok := l.buckets["a"]; ok {
		t.Error("an idle full bucket was kept")
	}
}

func TestRefund(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 2)
	l.now = func() time.Time { return now }
	for range 5 { // requests that do not count leave nothing behind
		if ok, _ := l.Allow("ip"); !ok {
			t.Fatal("refunded tokens not given back")
		}
		l.Refund("ip")
	}
	if n := l.Len(); n != 0 {
		t.Fatalf("%d buckets held for refunded requests", n)
	}
	l.Allow("ip")
	l.Allow("ip")
	if ok, wait := l.Allow("ip"); ok || wait != time.Second {
		t.Fatalf("after 2 counted: %v, %s", ok, wait)
	}
	l.Refund("never-seen") // no bucket: nothing to give back, nothing made
	if n := l.Len(); n != 1 {
		t.Fatalf("%d buckets, want 1", n)
	}
	now = now.Add(time.Second)
	if ok, _ := l.Allow("ip"); !ok {
		t.Fatal("not refilled")
	}
}

// Requests sent at once each take a token before any of them is done, so no more than the burst get through.
func TestConcurrentBurst(t *testing.T) {
	l := New(0.001, 3)
	var passed atomic.Int32
	var wg sync.WaitGroup
	for range 100 {
		wg.Go(func() {
			if ok, _ := l.Allow("ip"); ok {
				passed.Add(1)
			}
		})
	}
	wg.Wait()
	if n := passed.Load(); n != 3 {
		t.Fatalf("%d of 100 concurrent requests passed, want the burst of 3", n)
	}
}

func TestMaxKeys(t *testing.T) {
	l := New(0.001, 1) // buckets take ~17 minutes to refill: the sweep drops none
	l.MaxKeys = 1000
	for i := range 100_000 {
		l.Allow(Key(netip.AddrFrom4([4]byte{10, byte(i >> 16), byte(i >> 8), byte(i)}).String(), 64))
		if n := l.Len(); n > 1000 {
			t.Fatalf("%d buckets held after %d addresses", n, i+1)
		}
	}
}

func TestKey(t *testing.T) {
	for _, c := range []struct {
		addr string
		bits int
		want string
	}{
		{"192.0.2.7", 64, "192.0.2.7"},
		{"::ffff:192.0.2.7", 64, "192.0.2.7"},
		{"2001:db8:1:2:3:4:5:6", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2:ffff::1", 64, "2001:db8:1:2::/64"},
		{"2001:db8:1:2:3:4:5:6", 48, "2001:db8:1::/48"},
		{"2001:db8::1", 128, "2001:db8::1/128"},
		{"not-an-ip", 64, "not-an-ip"},
	} {
		if got := Key(c.addr, c.bits); got != c.want {
			t.Errorf("Key(%q, %d) = %q, want %q", c.addr, c.bits, got, c.want)
		}
	}
}

func TestPerKey(t *testing.T) {
	p := NewPerKey(2)
	r1, ok1 := p.Acquire("a")
	r2, ok2 := p.Acquire("a")
	if _, ok3 := p.Acquire("a"); !ok1 || !ok2 || ok3 {
		t.Fatalf("places for a: %v %v %v, want true true false", ok1, ok2, ok3)
	}
	if _, ok := p.Acquire("b"); !ok {
		t.Fatal("b refused while a is at its cap")
	}
	r1()
	r1() // twice gives back one place only
	if _, ok := p.Acquire("a"); !ok {
		t.Fatal("a's released place not given back")
	}
	if _, ok := p.Acquire("a"); ok {
		t.Fatal("a released twice got two places back")
	}
	r2()
	if release, ok := NewPerKey(0).Acquire("x"); !ok {
		t.Fatal("nil PerKey refused")
	} else {
		release()
	}
}

func TestNilLimitsNothing(t *testing.T) {
	l := New(0, 5)
	if l != nil {
		t.Fatal("a zero rate gave a limiter")
	}
	if ok, _ := l.Allow("x"); !ok {
		t.Fatal("nil Limiter refused")
	}
	l.Refund("x")
	s := NewSlots(0, time.Second)
	release, err := s.Acquire(context.Background(), "x")
	if s != nil || err != nil {
		t.Fatal(s, err)
	}
	release()
}

func TestSlots(t *testing.T) {
	s := NewSlots(1, 50*time.Millisecond)
	release, err := s.Acquire(context.Background(), "checks")
	if err != nil {
		t.Fatal(err)
	}
	_, err = s.Acquire(context.Background(), "checks")
	var rl *Error
	if !errors.As(err, &rl) || rl.Status != 503 || rl.RetryAfterSeconds() != "1" {
		t.Fatalf("second slot: %v", err)
	}
	go func() { time.Sleep(10 * time.Millisecond); release() }()
	s.wait = 5 * time.Second
	r2, err := s.Acquire(context.Background(), "checks")
	if err != nil {
		t.Fatal("not acquired once the slot was released:", err)
	}
	r2()
}
