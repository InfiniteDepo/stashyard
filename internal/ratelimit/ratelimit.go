// SPDX-License-Identifier: Apache-2.0

// Package ratelimit bounds how much of a node one client, or all clients together, can take: token buckets kept
// per key (a client address, say) and a cap on work running at once. Both answer with an *Error, which clients get
// as 429 Too Many Requests or 503 Service Unavailable, with Retry-After.
package ratelimit

import (
	"context"
	"fmt"
	"math"
	"net/http"
	"net/netip"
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

// DefaultMaxKeys bounds how many keys a Limiter tracks at once.
const DefaultMaxKeys = 100_000

// Limiter is a token bucket per key, filled at a rate up to a burst. Buckets idle long enough to be full again are
// dropped, and at most MaxKeys are kept: past that, an arbitrary one is evicted (which only ever gives a client a
// full bucket early). A nil Limiter limits nothing.
type Limiter struct {
	rate, burst float64
	now         func() time.Time
	// MaxKeys caps the buckets held; set it before use.
	MaxKeys int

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
	return &Limiter{rate: perSecond, burst: float64(max(burst, 1)), now: time.Now, MaxKeys: DefaultMaxKeys,
		buckets: map[string]*bucket{}}
}

// Allow takes a token from key's bucket. When there is none, it reports how long until there is.
func (l *Limiter) Allow(key string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.bucket(key, now)
	l.refill(b, now)
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// Check reports whether key's bucket has a token, without taking one or keeping any state for key: with Charge, it
// limits only what some requests cost (failed sign-ins). Requests checked at once may all pass before any is
// charged, so cap those running at once per key too (PerKey).
func (l *Limiter) Check(key string) (bool, time.Duration) {
	if l == nil {
		return true, 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.buckets[key]
	if !ok {
		return true, 0
	}
	l.refill(b, l.now())
	if b.tokens >= 1 {
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// Charge takes a token from key's bucket, into debt if need be, so every charge is repaid before Check passes again.
// The debt is bounded by the requests that passed Check before any was charged, which PerKey caps.
func (l *Limiter) Charge(key string) {
	if l == nil {
		return
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	b := l.bucket(key, now)
	l.refill(b, now)
	b.tokens--
}

// bucket returns key's bucket, making a full one if there is none. Call with mu held.
func (l *Limiter) bucket(key string, now time.Time) *bucket {
	if b, ok := l.buckets[key]; ok {
		return b
	}
	l.sweep(now)
	if len(l.buckets) >= max(l.MaxKeys, 1) {
		for k := range l.buckets { // an arbitrary one
			delete(l.buckets, k)
			break
		}
	}
	b := &bucket{tokens: l.burst, at: now}
	l.buckets[key] = b
	return b
}

// Len returns the number of buckets held.
func (l *Limiter) Len() int {
	if l == nil {
		return 0
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	return len(l.buckets)
}

func (l *Limiter) refill(b *bucket, now time.Time) {
	if elapsed := now.Sub(b.at).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.at = now
	}
}

// sweep drops the buckets that have refilled, at most once a second: a full bucket and a missing one behave the
// same. Call with mu held.
func (l *Limiter) sweep(now time.Time) {
	full := time.Duration(l.burst / l.rate * float64(time.Second))
	if now.Sub(l.lastSweep) < min(full, time.Second) {
		return
	}
	l.lastSweep = now
	for k, b := range l.buckets {
		if b.tokens+now.Sub(b.at).Seconds()*l.rate >= l.burst { // a bucket in debt takes longer than full
			delete(l.buckets, k)
		}
	}
}

// Key is the key of a client address: the address itself for IPv4, and its prefix of v6Bits for IPv6, where one
// client usually holds a whole /64. An address that does not parse is its own key.
func Key(addr string, v6Bits int) string {
	a, err := netip.ParseAddr(addr)
	if err != nil {
		return addr
	}
	if a = a.Unmap(); a.Is4() {
		return a.String()
	}
	if p, err := a.Prefix(min(max(v6Bits, 0), 128)); err == nil {
		return p.String()
	}
	return a.String()
}

// PerKey caps the work running at once for each key; past the cap, Acquire waits up to its wait for a place, then
// refuses. A nil PerKey caps nothing.
type PerKey struct {
	max  int
	wait time.Duration
	mu   sync.Mutex
	keys map[string]*keySlots
}

type keySlots struct {
	sem   chan struct{}
	users int // holding or waiting for a place; the entry goes with the last
}

// NewPerKey returns a PerKey allowing n at once per key, waiting up to wait for a place; n <= 0 returns nil.
func NewPerKey(n int, wait time.Duration) *PerKey {
	if n <= 0 {
		return nil
	}
	return &PerKey{max: n, wait: wait, keys: map[string]*keySlots{}}
}

// Acquire takes one of key's places, waiting up to the PerKey's wait, and returns its release. Past the wait, it
// returns a 429 *Error with msg.
func (p *PerKey) Acquire(ctx context.Context, key, msg string) (func(), error) {
	if p == nil {
		return func() {}, nil
	}
	p.mu.Lock()
	ks, ok := p.keys[key]
	if !ok {
		ks = &keySlots{sem: make(chan struct{}, p.max)}
		p.keys[key] = ks
	}
	ks.users++
	p.mu.Unlock()
	leave := func() {
		p.mu.Lock()
		defer p.mu.Unlock()
		if ks.users--; ks.users == 0 {
			delete(p.keys, key)
		}
	}
	release := func() {
		<-ks.sem
		leave()
	}
	select {
	case ks.sem <- struct{}{}:
		return sync.OnceFunc(release), nil
	default:
	}
	t := time.NewTimer(p.wait)
	defer t.Stop()
	select {
	case ks.sem <- struct{}{}:
		return sync.OnceFunc(release), nil
	case <-ctx.Done():
		leave()
		return nil, ctx.Err()
	case <-t.C:
		leave()
		return nil, &Error{Status: http.StatusTooManyRequests, RetryAfter: time.Second, Msg: msg}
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
