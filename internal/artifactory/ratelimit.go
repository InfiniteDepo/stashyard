// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"math"
	"net/http"
	"strconv"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
)

// Default rates (ADR 0020 "Rate limiting"): every request under the prefix, and api/search/* on top.
const (
	defaultRate        = 200
	defaultBurst       = 400
	defaultSearchRate  = 10
	defaultSearchBurst = 20
)

// limiter is a token bucket per caller, on this node. Buckets idle long enough to be full again are dropped, so
// the map holds only callers seen lately.
type limiter struct {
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

func newLimiter(perSecond, burst int) *limiter {
	return &limiter{rate: float64(perSecond), burst: float64(burst), now: time.Now, buckets: map[string]*bucket{}}
}

// allow takes a token from key's bucket. When it is empty, allow reports how long until a token is there.
func (l *limiter) allow(key string) (bool, time.Duration) {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := l.now()
	l.sweep(now)
	b, ok := l.buckets[key]
	if !ok {
		b = &bucket{tokens: l.burst, at: now}
		l.buckets[key] = b
	} else if elapsed := now.Sub(b.at).Seconds(); elapsed > 0 {
		b.tokens = math.Min(l.burst, b.tokens+elapsed*l.rate)
		b.at = now
	}
	if b.tokens >= 1 {
		b.tokens--
		return true, 0
	}
	return false, time.Duration((1 - b.tokens) / l.rate * float64(time.Second))
}

// sweep drops the buckets that have refilled, at most once per refill time. A full bucket and a missing one
// behave the same.
func (l *limiter) sweep(now time.Time) {
	full := time.Duration(l.burst / l.rate * float64(time.Second))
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

// rateKey names the caller a bucket belongs to: the API key, else the user, else the client address. A request
// whose credentials do not resolve counts against its address, so failing credentials are limited too.
func (h *Handler) rateKey(r *http.Request) string {
	p, err := h.opts.Auth.Principal(r)
	switch {
	case err != nil || p == nil || p.Anonymous():
	case p.Token != nil:
		return "key:" + strconv.FormatInt(p.Token.ID, 10)
	case p.User != nil:
		return "user:" + strconv.FormatInt(p.User.ID, 10)
	case p.Method == auth.MethodBootstrap:
		return "bootstrap"
	}
	return "ip:" + h.opts.Auth.ClientIP(r)
}

// limited applies the rate limits to r. Over a limit, it answers 429 with Retry-After and reports true.
func (h *Handler) limited(w http.ResponseWriter, r *http.Request, search bool) bool {
	if h.rate == nil {
		return false
	}
	key := h.rateKey(r)
	ok, wait := h.rate.allow(key)
	if ok && search {
		ok, wait = h.searchRate.allow(key)
	}
	if ok {
		return false
	}
	w.Header().Set("Retry-After", strconv.Itoa(max(1, int(math.Ceil(wait.Seconds())))))
	writeError(w, http.StatusTooManyRequests, "too many requests")
	return true
}

// orDefault returns n, or def when n is zero.
func orDefault(n, def int) int {
	if n == 0 {
		return def
	}
	return n
}
