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

func TestCheckAndCharge(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 2)
	l.now = func() time.Time { return now }
	for range 5 {
		if ok, _ := l.Check("ip"); !ok {
			t.Fatal("Check took a token")
		}
	}
	if n := l.Len(); n != 0 {
		t.Fatalf("%d buckets held for checks alone", n)
	}
	l.Charge("ip")
	l.Charge("ip")
	if ok, wait := l.Check("ip"); ok || wait != time.Second {
		t.Fatalf("after 2 charges: %v, %s", ok, wait)
	}
	l.Charge("ip") // into debt: each charge is repaid
	l.Charge("ip")
	if _, wait := l.Check("ip"); wait != 3*time.Second {
		t.Fatalf("in debt: wait %s, want 3s", wait)
	}
	now = now.Add(3 * time.Second)
	if ok, _ := l.Check("ip"); !ok {
		t.Fatal("not refilled")
	}
}

// Failures checked at once all pass Check before any is charged; each is still repaid: with a burst of 1 at one
// token a second, 8 failures keep the next check out for 8 seconds, even across a sweep.
func TestConcurrentFailuresRepaid(t *testing.T) {
	now := time.Unix(1000, 0)
	l := New(1, 1)
	l.now = func() time.Time { return now }
	var mu sync.Mutex
	var passed atomic.Int32
	var checked, wg sync.WaitGroup
	checked.Add(8)
	for range 8 {
		wg.Go(func() {
			ok, _ := l.Check("ip")
			checked.Done()
			checked.Wait() // all checked before any is charged
			if ok {
				passed.Add(1)
				mu.Lock()
				l.Charge("ip")
				mu.Unlock()
			}
		})
	}
	wg.Wait()
	if passed.Load() != 8 {
		t.Fatalf("%d of 8 passed Check", passed.Load())
	}
	if ok, wait := l.Check("ip"); ok || wait != 8*time.Second {
		t.Fatalf("after 8 failures: %v, wait %s, want 8s", ok, wait)
	}
	now = now.Add(5 * time.Second)
	l.Allow("other") // sweeps: the bucket in debt is kept
	if ok, wait := l.Check("ip"); ok || wait != 3*time.Second {
		t.Fatalf("5s later: %v, wait %s, want 3s", ok, wait)
	}
	now = now.Add(3 * time.Second)
	if ok, _ := l.Check("ip"); !ok {
		t.Fatal("not repaid after 8s")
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
	ctx := context.Background()
	p := NewPerKey(2, 20*time.Millisecond)
	r1, err1 := p.Acquire(ctx, "a", "busy")
	_, err2 := p.Acquire(ctx, "a", "busy")
	if err1 != nil || err2 != nil {
		t.Fatal(err1, err2)
	}
	_, err := p.Acquire(ctx, "a", "busy")
	if rl, ok := errors.AsType[*Error](err); !ok || rl.Status != 429 || rl.Msg != "busy" {
		t.Fatalf("third place for a after the wait: %v", err)
	}
	rb, err := p.Acquire(ctx, "b", "busy")
	if err != nil {
		t.Fatal("b refused while a is at its cap:", err)
	}
	rb()
	p.wait = 5 * time.Second
	go func() { time.Sleep(10 * time.Millisecond); r1(); r1() }() // twice gives back one place only
	r3, err := p.Acquire(ctx, "a", "busy")
	if err != nil {
		t.Fatal("not given a's released place while waiting:", err)
	}
	p.wait = 20 * time.Millisecond
	if _, err := p.Acquire(ctx, "a", "busy"); err == nil {
		t.Fatal("a released twice got two places back")
	}
	r3()
	if release, err := NewPerKey(0, time.Second).Acquire(ctx, "x", "busy"); err != nil {
		t.Fatal("nil PerKey refused")
	} else {
		release()
	}
}

// Waiting callers beyond the cap all get through in turn when each holds its place briefly, and no state is left.
func TestPerKeyWaits(t *testing.T) {
	p := NewPerKey(2, 5*time.Second)
	var wg sync.WaitGroup
	var failed atomic.Int32
	for range 16 {
		wg.Go(func() {
			release, err := p.Acquire(context.Background(), "a", "busy")
			if err != nil {
				failed.Add(1)
				return
			}
			time.Sleep(5 * time.Millisecond)
			release()
		})
	}
	wg.Wait()
	if failed.Load() != 0 {
		t.Fatalf("%d of 16 refused", failed.Load())
	}
	if len(p.keys) != 0 {
		t.Fatalf("%d keys left", len(p.keys))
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
	l.Charge("x")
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
