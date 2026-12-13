// SPDX-License-Identifier: Apache-2.0

package live

// This file has no build tag, so the retry helper's unit tests run with the ordinary unit tests too; the live tests
// that use it (live_test.go) need -tags live.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"syscall"
	"time"
)

const (
	// upstreamRetries is how many times a request straight to a public upstream is repeated after a transient failure.
	upstreamRetries = 3
	// upstreamBackoff is the wait before the first retry, doubled for each further one, plus up to half again of
	// jitter.
	upstreamBackoff = time.Second
	// maxRetryAfter caps the wait an upstream's Retry-After asks for.
	maxRetryAfter = 30 * time.Second
)

// upstreamRetrier sends the test's own requests straight to public upstreams (to fetch the checksums it compares
// against), repeating those that fail transiently: rate limits, gateway errors and dropped connections are the
// registries' weather, not what the test checks. It is never used for requests to Stashyard, whose answers are what
// the test asserts (see stashyardDo).
type upstreamRetrier struct {
	client *http.Client
	// logf logs each retry, so CI logs show them.
	logf func(format string, args ...any)
	// sleep waits between attempts; time.Sleep when nil.
	sleep func(time.Duration)
	// base is the first backoff; upstreamBackoff when zero.
	base time.Duration
	// now is the clock Retry-After dates are read against; time.Now when nil.
	now func() time.Time
}

// do sends req, retrying it up to upstreamRetries times on a 429, 502, 503 or 504 or a transient network error. A
// request with a body is retried only if the body can be replayed (req.GetBody, which http.NewRequest sets for
// in-memory readers). The last response or error is returned as is.
func (r upstreamRetrier) do(req *http.Request) (*http.Response, error) {
	replayable := req.Body == nil || req.Body == http.NoBody || req.GetBody != nil
	for attempt := 0; ; attempt++ {
		send := req
		if attempt > 0 && req.Body != nil && req.Body != http.NoBody {
			body, err := req.GetBody()
			if err != nil {
				return nil, fmt.Errorf("replaying the body of %s %s: %w", req.Method, req.URL, err)
			}
			send = req.Clone(req.Context())
			send.Body = body
		}
		res, err := r.client.Do(send)
		why := transient(res, err)
		if why == "" || !replayable || attempt == upstreamRetries {
			return res, err
		}
		wait := r.backoff(attempt)
		if res != nil {
			if ra, ok := r.retryAfter(res.Header.Get("Retry-After")); ok {
				wait = ra
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
			_ = res.Body.Close()
		}
		r.logf("upstream %s %s: %s; retry %d/%d in %v", req.Method, req.URL.Redacted(), why, attempt+1, upstreamRetries,
			wait.Round(time.Millisecond))
		if r.sleep != nil {
			r.sleep(wait)
		} else {
			time.Sleep(wait)
		}
	}
}

// transient says why a response or error is worth retrying, or returns "" if it is not.
func transient(res *http.Response, err error) string {
	if err != nil {
		var ne net.Error
		switch {
		case errors.Is(err, context.Canceled):
			return ""
		case errors.As(err, &ne) && ne.Timeout(),
			errors.Is(err, syscall.ECONNRESET), errors.Is(err, syscall.ECONNABORTED), errors.Is(err, syscall.EPIPE),
			errors.Is(err, io.EOF), errors.Is(err, io.ErrUnexpectedEOF):
			return err.Error()
		}
		return ""
	}
	switch res.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return res.Status
	}
	return ""
}

// backoff is the wait before retry attempt+1: base doubled per attempt, plus up to half of it again of jitter.
func (r upstreamRetrier) backoff(attempt int) time.Duration {
	base := r.base
	if base <= 0 {
		base = upstreamBackoff
	}
	d := base << attempt
	return d + rand.N(d/2+1) //nolint:gosec // jitter, not security
}

// retryAfter reads a Retry-After header (delay seconds or an HTTP date), capped at maxRetryAfter.
func (r upstreamRetrier) retryAfter(v string) (time.Duration, bool) {
	if v == "" {
		return 0, false
	}
	var d time.Duration
	if s, err := strconv.Atoi(v); err == nil {
		d = time.Duration(s) * time.Second
	} else if at, err := http.ParseTime(v); err == nil {
		now := time.Now
		if r.now != nil {
			now = r.now
		}
		d = at.Sub(now())
	} else {
		return 0, false
	}
	return min(max(d, 0), maxRetryAfter), true
}
