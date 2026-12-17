// SPDX-License-Identifier: Apache-2.0

package ratelimit

import (
	"context"
	"errors"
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
	l.Charge("ip")
	l.Charge("ip")
	if ok, wait := l.Check("ip"); ok || wait != time.Second {
		t.Fatalf("after 2 charges: %v, %s", ok, wait)
	}
	l.Charge("ip") // into debt: one token short at most
	l.Charge("ip")
	if _, wait := l.Check("ip"); wait != 2*time.Second {
		t.Fatalf("in debt: wait %s, want 2s", wait)
	}
	now = now.Add(2 * time.Second)
	if ok, _ := l.Check("ip"); !ok {
		t.Fatal("not refilled")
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
