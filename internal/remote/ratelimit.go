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
)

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

// hostGates holds, per upstream host, the backoff the host asked for: while a host is backing off, the node's
// requests to it wait for the end of the backoff instead of sending their own, and then one request (the probe)
// goes first; the others follow once it was answered with something other than a rate limit.
type hostGates struct {
	mu     sync.Mutex
	hosts  map[string]*hostGate
	labels map[string]bool // host labels of the metric so far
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

// retrier paces one fetch's requests: it waits out its host's backoff, sends at most opts.Attempts tries for
// failures other than rate limits, and keeps retrying rate-limit answers until the remote's rate-limit wait is
// used up.
type retrier struct {
	f        *Fetcher
	up       Upstream
	host     string
	deadline time.Time
	// tries counts the tries so far that failures other than a rate limit may repeat.
	tries   int
	limited int
	// probe is set while this fetch's request is the one testing a host after its backoff.
	probe bool
}

func (f *Fetcher) retrier(up Upstream, url string) *retrier {
	host := ""
	if u, err := neturl.Parse(url); err == nil {
		host = u.Host
	}
	budget := up.RateLimitWait
	if budget <= 0 {
		budget = f.opts.RateLimitWait
	}
	return &retrier{f: f, up: up, host: host, deadline: f.clock.Now().Add(budget), tries: 1}
}

// wait returns when a request may be sent to the host: at once unless the host is backing off. It fails with a
// *RateLimitError if the backoff ends after the fetch's rate-limit wait, and with the context's error as soon as
// the caller gives up.
func (r *retrier) wait(ctx context.Context) error {
	gs := &r.f.gates
	for {
		gs.mu.Lock()
		g := gs.hosts[r.host]
		if g == nil {
			gs.mu.Unlock()
			return nil
		}
		now := r.f.clock.Now()
		var timeout <-chan time.Time
		behindProbe := false
		switch {
		case now.Before(g.until):
			if g.until.After(r.deadline) {
				gs.mu.Unlock()
				return &RateLimitError{RetryAfter: g.until.Sub(now)}
			}
			timeout = r.f.clock.After(g.until.Sub(now))
		case !g.probing:
			g.probing, r.probe = true, true
			gs.mu.Unlock()
			return nil
		default:
			// Another request is testing the host: wait for its answer, within the fetch's rate-limit wait.
			behindProbe = true
			timeout = r.f.clock.After(r.deadline.Sub(now))
		}
		changed := g.changed
		gs.mu.Unlock()
		select {
		case <-ctx.Done():
			return ctx.Err()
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
	g := gs.hosts[r.host]
	probe := r.probe
	r.probe = false
	switch {
	case !until.IsZero():
		metrics.UpstreamRateLimited.WithLabelValues(gs.label(r.host)).Inc()
		if g == nil {
			if gs.hosts == nil {
				gs.hosts = map[string]*hostGate{}
			}
			g = &hostGate{changed: make(chan struct{})}
			gs.hosts[r.host] = g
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
		delete(gs.hosts, r.host)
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
