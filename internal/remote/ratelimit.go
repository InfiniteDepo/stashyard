// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"errors"
	"fmt"
	"math/rand/v2"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// ErrRateLimited is in the chain of a fetch that failed because the upstream kept rate limiting it (429 or 503,
// or a rate-limit page) for longer than the remote's rate-limit wait. Such an error is a *RateLimitError, which
// also matches ErrUpstream.
var ErrRateLimited = errors.New("upstream rate limit")

// RateLimitError is a fetch given up because the upstream rate limits it: waiting longer than the remote's
// rate-limit wait would be needed. RetryAfter is how long the upstream (or the backoff) asks to wait still, which
// clients are told in their own Retry-After.
type RateLimitError struct {
	RetryAfter time.Duration
	err        error
	// provisional marks a rate limit met inside a cluster-wide flight (see Once) that may still be waited out: Once
	// waits for the gate (key) outside the flight's lock, until deadline, and flies again. It never reaches callers.
	provisional bool
	key         string
	deadline    time.Time
}

func (e *RateLimitError) Error() string {
	msg := fmt.Sprintf("%s: retry after %s", ErrRateLimited, e.RetryAfter.Round(time.Second))
	if e.err != nil {
		msg += ": " + e.err.Error()
	}
	return msg
}

func (e *RateLimitError) Unwrap() []error {
	if e.err == nil {
		return []error{ErrRateLimited, ErrUpstream}
	}
	return []error{ErrRateLimited, ErrUpstream, e.err}
}

// RetryAfterSeconds is RetryAfter in whole seconds, rounded up, at least 1: a client's Retry-After.
func (e *RateLimitError) RetryAfterSeconds() int {
	return max(1, int((e.RetryAfter+time.Second-1)/time.Second))
}

// rateLimited reports whether err is an upstream answer that rate limits the client: 429, 503 or an error page
// handled as a 429.
func rateLimited(err error) (*statusError, bool) {
	var se *statusError
	if errors.As(err, &se) && (se.code == http.StatusTooManyRequests || se.code == http.StatusServiceUnavailable) {
		return se, true
	}
	return nil, false
}

// parseRetryAfter reads a Retry-After header: delay seconds or an HTTP date. ok is false when there is none or it
// cannot be read. A date in the past is a zero delay.
func parseRetryAfter(v string, now time.Time) (d time.Duration, ok bool) {
	v = strings.TrimSpace(v)
	if v == "" {
		return 0, false
	}
	if s, err := strconv.ParseInt(v, 10, 64); err == nil {
		if s < 0 {
			return 0, false
		}
		return time.Duration(min(s, int64(maxHostBackoff/time.Second))) * time.Second, true // no overflow
	}
	if at, err := http.ParseTime(v); err == nil {
		return max(at.Sub(now), 0), true
	}
	return 0, false
}

const (
	// rateLimitBackoff is the first wait after a rate-limit answer without Retry-After, doubled for each further one
	// up to maxRateLimitBackoff; each wait is jittered between half and all of it.
	rateLimitBackoff    = time.Second
	maxRateLimitBackoff = 30 * time.Second
	// maxHostBackoff caps how long a host is left alone after a Retry-After: a wrong or hostile header must not cut
	// an upstream off for days.
	maxHostBackoff = time.Hour
	// maxRateLimitHosts bounds the host label of stashyard_upstream_rate_limited_total. Requests go to the hosts of
	// the remotes' URLs and fileHosts, which are few; a host past this many is counted as "other".
	maxRateLimitHosts = 100
	// pruneGates is the number of gates past which expired ones are dropped when a new one is added, and maxGates
	// the most kept: past it the gate that ends first is dropped (hosts upstream data names, such as download
	// links, would otherwise each leave one for good).
	pruneGates = 256
	maxGates   = 1000
	// maxInPlaceWait is the longest a flight waits for a rate limit in place, holding its lock and connection (see
	// flightInfo.downloaded): a longer one is waited out outside the flight, which then flies again.
	maxInPlaceWait = 15 * time.Second
)

type (
	flightKey     struct{}
	revalidateKey struct{}
)

// flightInfo marks the context of a cluster-wide flight (Once): a rate limit is not waited out inside the flight,
// which holds a database connection and the flight's lock, but handed to Once as a provisional RateLimitError;
// the rate-limit wait counts from start.
type flightInfo struct {
	start time.Time
	// key is the flight's Once key, whose callers an in-place wait checks.
	key string
	// limited counts the flight's rate-limit answers, so its backoff keeps growing across flights.
	limited atomic.Int32
	// downloaded is set once the flight downloaded a file: a rate limit met after it (a checksum, say) is waited
	// out in place, holding a rate-limit slot, rather than flying again and downloading the file again.
	downloaded atomic.Bool
}

// Revalidating returns ctx marked, if stale is true, as refreshing something the caller has cached and serves when
// the upstream fails: a rate limit then fails at once (no rate-limit wait), so the cached copy is served without
// delay.
func Revalidating(ctx context.Context, stale bool) context.Context {
	if !stale {
		return ctx
	}
	return context.WithValue(ctx, revalidateKey{}, true)
}

// rateLimitWait is the wait after the n-th (from 1) rate-limit answer without a usable Retry-After: exponential,
// with jitter so that clients limited together do not come back together.
func rateLimitWait(n int) time.Duration {
	d := min(rateLimitBackoff<<min(n-1, 5), maxRateLimitBackoff)
	return d/2 + rand.N(d/2+1) //nolint:gosec // jitter, not security
}

// clock is the time source of rate-limit waits; tests replace it.
type clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

type realClock struct{}

func (realClock) Now() time.Time                         { return time.Now() }
func (realClock) After(d time.Duration) <-chan time.Time { return time.After(d) }

// hostGates holds, per upstream host (and credentials: see gateKey), the backoff the host asked for: while a host is backing off, the node's
// requests to it wait for the end of the backoff instead of sending their own, and then one request (the probe)
// goes first; the others follow once it was answered with something other than a rate limit.
type hostGates struct {
	mu     sync.Mutex
	hosts  map[string]*hostGate
	labels map[string]bool // host labels of the metric so far
	// slots and slotsOf count the fetches waiting for a rate limit, in all and per gate (see takeSlotLocked).
	slots   int
	slotsOf map[string]int
	// inPlace counts the flights waiting for a rate limit in place, holding a connection (see takeInPlaceLocked).
	inPlace int
}

type hostGate struct {
	until   time.Time
	probing bool
	// changed is closed and replaced when until or probing change.
	changed chan struct{}
}

func (g *hostGate) broadcast() {
	close(g.changed)
	g.changed = make(chan struct{})
}

// label returns the metric label for host. Call with mu held.
func (gs *hostGates) label(host string) string {
	if gs.labels[host] {
		return host
	}
	if len(gs.labels) >= maxRateLimitHosts {
		return "other"
	}
	if gs.labels == nil {
		gs.labels = map[string]bool{}
	}
	gs.labels[host] = true
	return host
}

// prune drops expired gates nobody tests, and past maxGates the one that ends first. Call with mu held.
func (gs *hostGates) prune(now time.Time) {
	if len(gs.hosts) < pruneGates {
		return
	}
	for k, g := range gs.hosts {
		if !g.probing && !now.Before(g.until) {
			delete(gs.hosts, k)
			g.broadcast()
		}
	}
	for len(gs.hosts) >= maxGates {
		var first string
		for k, g := range gs.hosts {
			if !g.probing && (first == "" || g.until.Before(gs.hosts[first].until)) {
				first = k
			}
		}
		if first == "" {
			return
		}
		gs.hosts[first].broadcast()
		delete(gs.hosts, first)
	}
}

// gateKey is the key of the gate of requests to host with up's credentials: an upstream may rate limit anonymous
// clients and not authenticated ones, so a remote with credentials has its own gate (by name: never by secret).
func gateKey(host string, up Upstream) string {
	if up.Username == "" && up.Password == "" && up.Auth == nil {
		return host
	}
	return host + "\x00" + up.Label
}

// retrier paces one fetch's requests: it waits out its host's backoff, sends at most opts.Attempts tries for
// failures other than rate limits, and keeps retrying rate-limit answers until the remote's rate-limit wait is
// used up. In a flight (see flightInfo) it does not wait for rate limits but returns provisional errors.
type retrier struct {
	f      *Fetcher
	up     Upstream
	host   string
	key    string
	flight bool
	// fi is the flight's info, if any; inPlace waits a rate limit out within the flight (after a download).
	fi      *flightInfo
	inPlace bool
	slot    bool
	// inPlaceUntil bounds the in-place wait that holds the slot (maxInPlaceWait).
	inPlaceUntil time.Time
	deadline     time.Time
	// tries counts the tries so far that failures other than a rate limit may repeat.
	tries   int
	limited int
	// probe is set while this fetch's request is the one testing a host after its backoff.
	probe bool
}

func (f *Fetcher) retrier(ctx context.Context, up Upstream, url string) *retrier {
	host := ""
	if u, err := neturl.Parse(url); err == nil {
		host = u.Host
	}
	budget := up.RateLimitWait
	if budget <= 0 {
		budget = f.opts.RateLimitWait
	}
	r := &retrier{f: f, up: up, host: host, key: gateKey(host, up), deadline: f.clock.Now().Add(budget), tries: 1}
	if fi, ok := ctx.Value(flightKey{}).(*flightInfo); ok {
		r.fi, r.deadline, r.limited = fi, fi.start.Add(budget), int(fi.limited.Load())
		r.flight, r.inPlace = !fi.downloaded.Load(), fi.downloaded.Load()
	}
	if ctx.Value(revalidateKey{}) != nil {
		r.flight, r.inPlace, r.deadline = false, false, f.clock.Now()
	}
	return r
}

// provisional is the error that hands a rate limit that may still be waited out to Once.
func (r *retrier) provisional(wait time.Duration, err error) *RateLimitError {
	return &RateLimitError{RetryAfter: wait, err: err, provisional: true, key: r.key, deadline: r.deadline}
}

// wait returns when a request may be sent to the host: at once unless the host is backing off. It fails with a
// *RateLimitError if the backoff ends after the fetch's rate-limit wait, and with the context's error as soon as
// the caller gives up.
func (r *retrier) wait(ctx context.Context) error {
	gs := &r.f.gates
	defer func() {
		if r.slot {
			r.f.releaseInPlace(r.key)
			r.slot = false
		}
	}()
	for {
		// An in-place wait holds the flight's connection for its callers only: give up once none is left.
		var gone <-chan struct{}
		none := false
		if r.inPlace && r.fi != nil && r.fi.key != "" {
			gone, none = r.f.noCallers(r.fi.key)
		}
		gs.mu.Lock()
		g := gs.hosts[r.key]
		if g == nil {
			gs.mu.Unlock()
			return nil
		}
		now := r.f.clock.Now()
		d := g.until.Sub(now)
		var timeout <-chan time.Time
		behindProbe := false
		if r.inPlace && (now.Before(g.until) || g.probing) {
			// Waiting within a flight holds its lock and connection: only briefly, in an in-place slot, and
			// otherwise outside the flight (provisional), which then flies again.
			if none {
				gs.mu.Unlock()
				return &RateLimitError{RetryAfter: max(d, rateLimitBackoff)}
			}
			if !r.slot {
				if !r.f.takeInPlaceLocked(r.key) {
					gs.mu.Unlock()
					return r.provisional(max(d, 0), nil)
				}
				r.slot, r.inPlaceUntil = true, now.Add(maxInPlaceWait)
			}
			if g.until.After(r.inPlaceUntil) || (!now.Before(r.inPlaceUntil) && g.probing) {
				gs.mu.Unlock()
				return r.provisional(max(d, 0), nil)
			}
		}
		switch {
		case now.Before(g.until):
			if g.until.After(r.deadline) {
				gs.mu.Unlock()
				return &RateLimitError{RetryAfter: d}
			}
			if r.flight {
				gs.mu.Unlock()
				return r.provisional(d, nil)
			}
			timeout = r.f.clock.After(d)
		case !g.probing:
			g.probing, r.probe = true, true
			gs.mu.Unlock()
			return nil
		default:
			// Another request is testing the host: wait for its answer, within the fetch's rate-limit wait.
			if r.flight {
				gs.mu.Unlock()
				return r.provisional(0, nil)
			}
			behindProbe = true
			end := r.deadline
			if r.slot && r.inPlaceUntil.Before(end) {
				end = r.inPlaceUntil
			}
			timeout = r.f.clock.After(end.Sub(now))
		}
		changed := g.changed
		gs.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-gone:
		case <-changed:
		case <-timeout:
			if behindProbe && !r.f.clock.Now().Before(r.deadline) {
				return &RateLimitError{RetryAfter: rateLimitBackoff}
			}
		}
	}
}

// record notes how a request sent after wait was answered: limited until a time (non-zero: the host rate limits
// it), answered otherwise (err is nil or not a rate limit), or not at all (ctx cancelled).
func (r *retrier) record(ctx context.Context, until time.Time) {
	gs := &r.f.gates
	gs.mu.Lock()
	defer gs.mu.Unlock()
	g := gs.hosts[r.key]
	probe := r.probe
	r.probe = false
	switch {
	case !until.IsZero():
		metrics.UpstreamRateLimited.WithLabelValues(gs.label(r.host)).Inc()
		if g == nil {
			if gs.hosts == nil {
				gs.hosts = map[string]*hostGate{}
			}
			gs.prune(r.f.clock.Now())
			g = &hostGate{changed: make(chan struct{})}
			gs.hosts[r.key] = g
		}
		if until.After(g.until) {
			g.until = until
		}
		if probe {
			g.probing = false
		}
		g.broadcast()
	case g == nil:
	case ctx.Err() != nil:
		// No answer: let another request test the host.
		if probe {
			g.probing = false
			g.broadcast()
		}
	case !r.f.clock.Now().Before(g.until):
		// The host answers again: its backoff is over.
		delete(gs.hosts, r.key)
		g.broadcast()
	case probe:
		g.probing = false
		g.broadcast()
	}
}

// again decides, after a request failed with err, whether to try again (after the backoff, which it sleeps for
// failures other than a rate limit; the next wait sits out a rate limit's) or to fail with the error it returns.
// transient marks a failure worth retrying whatever its kind (one while reading the body).
func (r *retrier) again(ctx context.Context, err error, transient bool) (bool, error) {
	if se, ok := rateLimited(err); ok {
		r.limited++
		if r.fi != nil {
			r.fi.limited.Store(int32(min(r.limited, 1<<20))) //nolint:gosec // bounded
		}
		wait := min(se.retryAfter, maxHostBackoff)
		if wait <= 0 {
			wait = rateLimitWait(r.limited)
		}
		now := r.f.clock.Now()
		r.record(ctx, now.Add(wait))
		if now.Add(wait).After(r.deadline) {
			r.f.opts.Logger.Info("upstream rate limit outlasts the rate-limit wait; failing the request", "upstream", r.up.Label,
				"host", r.host, "retry_after", wait.String(), "answers", r.limited)
			return false, &RateLimitError{RetryAfter: wait, err: err}
		}
		if r.flight {
			return false, r.provisional(wait, err)
		}
		r.f.opts.Logger.Info("upstream rate limit; waiting", "upstream", r.up.Label, "host", r.host, "wait", wait.String(),
			"answers", r.limited)
		metrics.UpstreamRetries.WithLabelValues(r.up.Label).Inc()
		return true, nil
	}
	r.record(ctx, time.Time{})
	if !transient && !retryable(err) {
		return false, err
	}
	if r.tries >= r.f.opts.Attempts || ctx.Err() != nil {
		if ctx.Err() != nil {
			return false, ctx.Err()
		}
		return false, fmt.Errorf("%w: giving up after %d attempts: %w", ErrUpstream, r.f.opts.Attempts, err)
	}
	r.tries++
	select {
	case <-ctx.Done():
		return false, ctx.Err()
	case <-r.f.clock.After(backoff(r.tries-1, err)):
	}
	metrics.UpstreamRetries.WithLabelValues(r.up.Label).Inc()
	return true, nil
}

// waitOutside waits, for Once and outside the flight's lock, until the gate a provisional rate limit rl names lets
// a request through: nil to fly again, or the final error (a *RateLimitError past the rate-limit wait, when no
// rate-limit slot is free, or when the flight of key has no caller left).
func (f *Fetcher) waitOutside(ctx context.Context, rl *RateLimitError, key string) error {
	final := func(wait time.Duration) error { return &RateLimitError{RetryAfter: max(wait, 0), err: rl.err} }
	gs := &f.gates
	gs.mu.Lock()
	ok := f.takeSlotLocked(rl.key)
	gs.mu.Unlock()
	if !ok {
		return final(rl.RetryAfter)
	}
	defer f.releaseSlot(rl.key)
	for {
		gone, none := f.noCallers(key)
		if none {
			return final(rl.RetryAfter)
		}
		gs.mu.Lock()
		g := gs.hosts[rl.key]
		now := f.clock.Now()
		if g == nil || (!now.Before(g.until) && !g.probing) {
			gs.mu.Unlock()
			return nil
		}
		var timeout <-chan time.Time
		behindProbe := false
		if now.Before(g.until) {
			if g.until.After(rl.deadline) {
				gs.mu.Unlock()
				return final(g.until.Sub(now))
			}
			timeout = f.clock.After(g.until.Sub(now))
		} else {
			behindProbe = true
			timeout = f.clock.After(rl.deadline.Sub(now))
		}
		until, changed := g.until, g.changed
		gs.mu.Unlock()
		select {
		case <-gone:
			if _, none := f.noCallers(key); none {
				return final(until.Sub(f.clock.Now()))
			}
		case <-ctx.Done():
			return ctx.Err()
		case <-changed:
		case <-timeout:
			if behindProbe && !f.clock.Now().Before(rl.deadline) {
				return final(rateLimitBackoff)
			}
		}
	}
}

// takeSlotLocked takes one of the MaxRateLimited slots of fetches waiting for a rate limit, for the gate key: no
// gate may hold more than half of them, so one long rate limit leaves room for the others. Call with gates.mu held.
func (f *Fetcher) takeSlotLocked(key string) bool {
	gs := &f.gates
	if gs.slots >= f.opts.MaxRateLimited || gs.slotsOf[key] >= max(1, f.opts.MaxRateLimited/2) {
		f.opts.Logger.Info("too many fetches waiting for upstream rate limits; failing the request", "waiting", gs.slots,
			"waiting_on_host", gs.slotsOf[key])
		return false
	}
	if gs.slotsOf == nil {
		gs.slotsOf = map[string]int{}
	}
	gs.slots++
	gs.slotsOf[key]++
	return true
}

// takeInPlaceLocked takes a rate-limit slot for key and one of the few for flights waiting in place, which hold a
// connection (a quarter of MaxRateLimited). Call with gates.mu held.
func (f *Fetcher) takeInPlaceLocked(key string) bool {
	gs := &f.gates
	if gs.inPlace >= max(1, f.opts.MaxRateLimited/4) || !f.takeSlotLocked(key) {
		return false
	}
	gs.inPlace++
	return true
}

func (f *Fetcher) releaseInPlace(key string) {
	f.gates.mu.Lock()
	f.gates.inPlace--
	f.gates.mu.Unlock()
	f.releaseSlot(key)
}

func (f *Fetcher) releaseSlot(key string) {
	gs := &f.gates
	gs.mu.Lock()
	defer gs.mu.Unlock()
	gs.slots--
	if gs.slotsOf[key]--; gs.slotsOf[key] == 0 {
		delete(gs.slotsOf, key)
	}
}
