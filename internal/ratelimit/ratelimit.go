// SPDX-License-Identifier: Apache-2.0

// Package ratelimit bounds how much of a node one client, or all clients together, can take: token buckets kept
// per key (a client address, say) and a cap on work running at once. Both answer with an *Error, which clients get
// as 429 Too Many Requests or 503 Service Unavailable, with Retry-After.
package ratelimit

import (
	"context"
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"
)

// Error refuses a request for now. Status is 429 for a client over its own limit and 503 for a node too busy for
// anyone; RetryAfter is when to come back.
type Error struct {
	Status     int
	RetryAfter time.Duration
	Msg        string
}

func (e *Error) Error() string { return e.Msg }

// RetryAfterSeconds is RetryAfter for the header: whole seconds, at least 1.
func (e *Error) RetryAfterSeconds() string {
	return strconv.Itoa(max(1, int(math.Ceil(e.RetryAfter.Seconds()))))
}

// Limiter is a token bucket per key, filled at a rate up to a burst. Buckets idle long enough to be full again are
// dropped, so it holds only keys seen lately. A nil Limiter limits nothing.
type Limiter struct {
	rate, burst float64
	now         func() time.Time

	mu        sync.Mutex
	buckets   map[string]*bucket
	lastSweep time.Time
}

type bucket struct {
	tokens float64
	at     time.Time
}

// New returns a Limiter refilling perSecond tokens a second up to burst; perSecond <= 0 returns nil, which limits
// nothing.
func New(perSecond float64, burst int) *Limiter {
	if perSecond <= 0 {
		return nil
	}
	return &Limiter{rate: perSecond, burst: float64(max(burst, 1)), now: time.Now, buckets: map[string]*bucket{}}
}

// Allow takes a token from key's bucket. When there is none, it reports how long until there is.
func (l *Limiter) Allow(key string) (bool, time.Duration) { return l.take(key, true) }

// Check reports whether key's bucket has a token, without taking it; Charge takes one. Together they limit what
// only some requests cost (failed sign-ins), checked before the request and charged after.
func (l *Limiter) Check(key string) (bool, time.Duration) { return l.take(key, false) }

// Charge takes a token from key's bucket, which may go into debt down to one token short.
func (l *Limiter) Charge(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, l.now())
	b.tokens = max(b.tokens-1, -1)
}

func (l *Limiter) take(key string, take bool) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b := l.bucket(key, l.now())
	if b.tokens >= 1 {
		if take {
			b.tokens--
		}
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// bucket returns key's bucket, refilled up to now. Call with mu held.
func (l *Limiter) bucket(key string, now time.Time) *bucket {
	l.sweep(now)
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[key] = b
	} else if elapsed := now.Sub(b.at).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.at = now
	}
	return b
}

// sweep drops the buckets that have refilled, at most once per refill time: a full bucket and a missing one behave
// the same.
func (l *Limiter) sweep(now time.Time) {
	full := time.Duration((l.burst + 1) / l.rate * float64(time.Second))
	if now.Sub(l.lastSweep) < full {
		return
	}
	l.lastSweep = now
	for k, b := range l.buckets {
		if now.Sub(b.at) >= full {
			delete(l.buckets, k)
		}
	}
}

// Slots caps work running at once. A nil Slots caps nothing.
type Slots struct {
	sem  chan struct{}
	wait time.Duration
}

// NewSlots returns Slots for n at once, where Acquire waits up to wait for one; n <= 0 returns nil.
func NewSlots(n int, wait time.Duration) *Slots {
	if n <= 0 {
		return nil
	}
	return &Slots{sem: make(chan struct{}, n), wait: wait}
}

// Acquire takes a slot, waiting up to the Slots' wait, and returns its release. Past the wait, it returns a 503
// *Error.
func (s *Slots) Acquire(ctx context.Context, what string) (func(), error) {
	if s == nil {
		return func() {}, nil
	}
	select {
	case s.sem <- struct{}{}:
		return s.release, nil
	default:
	}
	t := time.NewTimer(s.wait)
	defer t.Stop()
	select {
	case s.sem <- struct{}{}:
		return s.release, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	case <-t.C:
		return nil, &Error{Status: 503, RetryAfter: time.Second, Msg: fmt.Sprintf("too many %s at once; retry shortly", what)}
	}
}

func (s *Slots) release() { <-s.sem }
