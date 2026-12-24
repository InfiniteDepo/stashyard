// SPDX-License-Identifier: Apache-2.0

// Package remote downloads from upstream registries for remote repositories: retries with backoff, HTTP range
// resume after a dropped connection, per-upstream timeouts, stall detection, and cluster-wide single-flight so a
// file is fetched from the upstream once however many nodes and clients ask for it at the same time (ADR 0006).
package remote

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	neturl "net/url"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
	"golang.org/x/sync/singleflight"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/tracing"
)

// Errors.
var (
	ErrNotFound = errors.New("not found upstream")
	ErrAuth     = errors.New("upstream rejected the credentials")
	ErrUpstream = errors.New("upstream error")
)

// Upstream identifies an upstream and how to reach it.
type Upstream struct {
	// Label names the upstream in metrics: the remote repository's name. URLs, which upstreams can supply (a
	// download link on any host), would make the series unbounded.
	Label    string
	Username string
	// Password is sent with Username as basic auth, or alone as a bearer token.
	Password string
	// Timeout bounds connecting and waiting for response headers. Zero means the fetcher default.
	Timeout time.Duration
	// RateLimitWait is how long a fetch keeps retrying an upstream that answers 429 or 503 (rate limiting it)
	// before it fails with a *RateLimitError. Zero means the fetcher default.
	RateLimitWait time.Duration
	// Header is added to every request (for example Accept for registry manifests).
	Header http.Header
	// Auth, if set, authorizes requests instead of Username and Password, and may answer an authentication
	// challenge (such as a registry's bearer token flow) so the request is retried once.
	Auth Authenticator
	// RedirectHosts are hosts redirects may go to whatever their address (the remote's fileHosts), such as an
	// internal object store an internal upstream redirects downloads to.
	RedirectHosts []string
}

// Authenticator authorizes upstream requests that need more than static credentials.
type Authenticator interface {
	// Authorize sets the request's credentials.
	Authorize(req *http.Request)
	// Challenge is called after a 401 with the WWW-Authenticate header; it returns true when it obtained new
	// credentials and the request should be retried.
	Challenge(ctx context.Context, wwwAuthenticate string) (bool, error)
}

// Options configures a Fetcher.
type Options struct {
	// Attempts is the number of tries for a download, including range resumes, after failures other than rate
	// limits. Default 4.
	Attempts int
	// RateLimitWait is how long a fetch keeps retrying an upstream that rate limits it (429 or 503), unless the
	// Upstream sets its own. Default 2m.
	RateLimitWait time.Duration
	// Timeout is the default connect and response-header timeout. Default 30s.
	Timeout time.Duration
	// StallTimeout and StallMinBytes abort and resume a body download that delivers fewer than StallMinBytes in
	// StallTimeout of waiting for it (time spent waiting on the reader, not the upstream, does not count).
	// Defaults 30s and 1 KiB.
	StallTimeout  time.Duration
	StallMinBytes int64
	// MaxDownload bounds one shared download from start to finish. Default 1h.
	MaxDownload time.Duration
	// Transport overrides the HTTP transport (tests). The default honours HTTP(S)_PROXY.
	Transport http.RoundTripper
	// MaxRateLimited bounds the cluster-wide flights (see Once) waiting for an upstream rate limit at once; past it
	// a rate-limited fetch fails at once with a RateLimitError. Default half the pool's connections (16 without a
	// pool).
	MaxRateLimited int
	// Trace adds an OpenTelemetry client span to every upstream request.
	Trace  bool
	Logger *slog.Logger
}

// Fetcher downloads upstream files into the blob store.
type Fetcher struct {
	pool   *pgxpool.Pool
	blobs  *blob.Store
	client *http.Client
	opts   Options
	sf     singleflight.Group
	gates  hostGates
	clock  clock
	// callers counts, per Once key, the callers still waiting for the flight.
	callersMu sync.Mutex
	callers   map[string]*onceCallers
}

// onceCallers counts the callers of a key's flight. empty is closed while there are none (a caller joining later
// replaces it); the entry lives while there are callers or a flight.
type onceCallers struct {
	n      int
	flying bool
	empty  chan struct{}
}

func (f *Fetcher) join(key string) {
	f.callersMu.Lock()
	defer f.callersMu.Unlock()
	c := f.callers[key]
	if c == nil {
		c = &onceCallers{empty: make(chan struct{})}
		f.callers[key] = c
	} else if c.n == 0 {
		c.empty = make(chan struct{}) // a caller for a flight that was waiting for nobody
	}
	c.n++
}

func (f *Fetcher) leave(key string) {
	f.callersMu.Lock()
	defer f.callersMu.Unlock()
	c := f.callers[key]
	if c.n--; c.n == 0 {
		close(c.empty)
		if !c.flying {
			delete(f.callers, key)
		}
	}
}

// flying marks key's flight as running or not.
func (f *Fetcher) flying(key string, on bool) {
	f.callersMu.Lock()
	defer f.callersMu.Unlock()
	c := f.callers[key]
	if c == nil {
		c = &onceCallers{empty: make(chan struct{})}
		close(c.empty)
		f.callers[key] = c
	}
	c.flying = on
	if !on && c.n == 0 {
		delete(f.callers, key)
	}
}

// noCallers returns a channel closed when key's flight has no caller left, and whether that is already so.
func (f *Fetcher) noCallers(key string) (<-chan struct{}, bool) {
	f.callersMu.Lock()
	defer f.callersMu.Unlock()
	c := f.callers[key]
	if c == nil {
		return nil, true
	}
	return c.empty, c.n == 0
}

// NewFetcher returns a Fetcher.
func NewFetcher(pool *pgxpool.Pool, blobs *blob.Store, opts Options) *Fetcher {
	if opts.Attempts <= 0 {
		opts.Attempts = 4
	}
	if opts.RateLimitWait <= 0 {
		opts.RateLimitWait = 2 * time.Minute
	}
	if opts.MaxRateLimited <= 0 {
		opts.MaxRateLimited = 16
		if pool != nil {
			opts.MaxRateLimited = max(1, int(pool.Config().MaxConns)/2)
		}
	}
	if opts.Timeout <= 0 {
		opts.Timeout = 30 * time.Second
	}
	if opts.StallTimeout <= 0 {
		opts.StallTimeout = 30 * time.Second
	}
	if opts.StallMinBytes <= 0 {
		opts.StallMinBytes = 1 << 10
	}
	if opts.MaxDownload <= 0 {
		opts.MaxDownload = time.Hour
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Transport == nil {
		opts.Transport = &http.Transport{
			Proxy:                 http.ProxyFromEnvironment,
			DialContext:           GuardedDial(&net.Dialer{Timeout: opts.Timeout, KeepAlive: 30 * time.Second}),
			ForceAttemptHTTP2:     true,
			MaxIdleConnsPerHost:   16,
			IdleConnTimeout:       90 * time.Second,
			TLSHandshakeTimeout:   opts.Timeout,
			ExpectContinueTimeout: time.Second,
			// Cache exactly the bytes the upstream serves: a .tar.gz sent with Content-Encoding: gzip must not
			// be decompressed on the way in.
			DisableCompression: true,
		}
	}
	rt := opts.Transport
	if opts.Trace {
		rt = tracing.Transport(rt)
	}
	return &Fetcher{pool: pool, blobs: blobs, client: &http.Client{Transport: rt, CheckRedirect: checkRedirect},
		opts: opts, clock: realClock{}, callers: map[string]*onceCallers{}}
}

// checkRedirect refuses redirects from https to plain http and, to another host, to addresses that are not public
// (an upstream must not point the server at its own network), and sends the upstream's credentials only to the host
// the request was made to: a redirect elsewhere loses them, even to a subdomain (which Go would keep them for).
func checkRedirect(req *http.Request, via []*http.Request) error {
	if len(via) >= 10 {
		return fmt.Errorf("%w: stopped after 10 redirects", ErrUpstream)
	}
	if via[len(via)-1].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return fmt.Errorf("%w: refusing a redirect from https to %s", ErrUpstream, req.URL.Scheme)
	}
	if req.URL.Host != via[0].URL.Host {
		req.Header.Del("Authorization")
	}
	return CheckRedirectHop(req, via)
}

// Once runs fetch at most once at a time per key across the whole cluster, and skips it if done reports the work
// is already finished. Concurrent callers on this node share one execution; callers on other nodes wait on a
// PostgreSQL advisory lock and then find the work done. A failure is shared too, by both: a caller on this node
// gets the shared execution's error, and a node that waited for another's lock gets the error that node published
// (an upstream 404, say) instead of asking the upstream again. Failures are not remembered past the flight: the
// next caller tries again. The shared execution is detached from the callers'
// contexts (bounded by MaxDownload), so one impatient client cannot abort a download others are waiting for.
//
// An upstream rate limit is not waited out inside the flight, which holds a pool connection and the lock: the
// flight ends, waits for the host's backoff with neither, and flies again (finding the work done if another node
// did it meanwhile). That wait ends as soon as no caller is left.
//
// done and fetch receive the connection holding the lock and must do their database work on it: taking a second
// pool connection while holding this one can exhaust the pool and deadlock the node under concurrent cold fetches.
func (f *Fetcher) Once(ctx context.Context, key string, done func(context.Context, db.Conn) (bool, error), fetch func(context.Context, db.Conn) error) error {
	metrics.MarkUpstream(ctx)
	f.join(key)
	defer f.leave(key)
	leader := false
	ch := f.sf.DoChan(key, func() (any, error) {
		leader = true
		f.flying(key, true)
		defer f.flying(key, false)
		sctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), f.opts.MaxDownload)
		defer cancel()
		fi := &flightInfo{start: f.clock.Now(), key: key}
		sctx = context.WithValue(sctx, flightKey{}, fi)
		lock := db.LockKey("remote-fetch", key)
		flight := func() error { return f.flight(sctx, lock, done, fetch) }
		for {
			err := flight()
			// A database failover ended the flight (its lock's session, or the connection its result was to be
			// stored on): fly again on the new primary, where the file may already be stored by another node.
			for wait, until := time.Second, time.Now().Add(failoverRetry); db.Unavailable(err) && time.Now().Before(until); wait = min(2*wait, 4*time.Second) {
				select {
				case <-sctx.Done():
					return nil, err
				case <-time.After(wait):
				}
				db.Retries.WithLabelValues("remote-fetch").Inc()
				err = flight()
			}
			var rl *RateLimitError
			if !errors.As(err, &rl) || !rl.provisional {
				return nil, err
			}
			// Rate limited: wait without the lock and its connection, then fly again.
			if err := f.waitOutside(sctx, rl, key); err != nil {
				return nil, err
			}
			// The new flight starts over (an in-place wait that ran too long ends up here).
			fi.downloaded.Store(false)
		}
	})
	select {
	case <-ctx.Done():
		return ctx.Err()
	case r := <-ch:
		if r.Shared && !leader {
			metrics.UpstreamShared.WithLabelValues("node").Inc()
		}
		return r.Err
	}
}

// failoverRetry is how long a flight that a database failover interrupted is tried again.
const failoverRetry = 30 * time.Second

// flight runs one attempt of Once's work under the cluster-wide lock.
func (f *Fetcher) flight(sctx context.Context, lock int64, done func(context.Context, db.Conn) (bool, error), fetch func(context.Context, db.Conn) error) error {
	return db.WithLockListen(sctx, f.pool, lock, flightChannel, func(conn *pgxpool.Conn, notes []string) error {
		ok, err := done(sctx, conn)
		if err != nil || ok {
			if ok {
				// Another node fetched it while this one waited for the lock.
				metrics.UpstreamShared.WithLabelValues("cluster").Inc()
			}
			return err
		}
		if err := sharedFailure(lock, notes); err != nil {
			// Another node's fetch, which this one waited for, failed: share its result rather than ask the
			// upstream again. Nothing is remembered beyond this flight.
			metrics.UpstreamShared.WithLabelValues("cluster").Inc()
			return err
		}
		err = fetch(sctx, conn)
		if err != nil && sctx.Err() == nil {
			publishFailure(sctx, conn, lock, err)
		}
		return err
	})
}

// flightChannel is the PostgreSQL notification channel on which a node that failed to fetch a file tells the nodes
// waiting for its lock (see Once), so they share the failure instead of asking the upstream again.
const flightChannel = "stashyard_remote_fetch"

// Failure kinds in flight notifications: "<lock key> <kind> <message>".
const (
	failNotFound    = "not_found"
	failAuth        = "auth"
	failError       = "error"
	failRateLimited = "rate_limited" // the message starts with the Retry-After in seconds
)

// publishFailure tells the nodes waiting for lock that the fetch under it failed with err, if err is the
// upstream's answer. It runs on the lock's
// connection before the lock is released, so every waiter has the notification once it holds the lock.
func publishFailure(ctx context.Context, conn db.Conn, lock int64, err error) {
	var (
		kind string
		rl   *RateLimitError
	)
	msg := err.Error()
	switch {
	case errors.As(err, &rl) && rl.provisional:
		return // the flight waits and flies again: waiters try for themselves
	case errors.As(err, &rl):
		kind = failRateLimited
		msg = strconv.Itoa(rl.RetryAfterSeconds()) + " " + msg
	case errors.Is(err, ErrNotFound):
		kind = failNotFound
	case errors.Is(err, ErrAuth):
		kind = failAuth
	case errors.Is(err, ErrUpstream):
		kind = failError
	default:
		return // not the upstream's answer (a database error, say): waiters try for themselves
	}
	// pg_notify refuses invalid UTF-8 (an upstream URL or body in the message may hold some).
	msg = Truncate(strings.ToValidUTF8(msg, "\uFFFD"), 1000)
	_, _ = conn.Exec(ctx, "SELECT pg_notify($1, $2)", flightChannel, fmt.Sprintf("%d %s %s", lock, kind, msg))
}

// Truncate cuts s to at most n bytes on a rune boundary, marking a cut with "…".
func Truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + "…"
}

// sharedFailure returns the failure another node published for lock among notes, or nil.
func sharedFailure(lock int64, notes []string) error {
	prefix := strconv.FormatInt(lock, 10) + " "
	for i := len(notes) - 1; i >= 0; i-- {
		rest, ok := strings.CutPrefix(notes[i], prefix)
		if !ok {
			continue
		}
		kind, msg, _ := strings.Cut(rest, " ")
		switch kind {
		case failNotFound:
			return fmt.Errorf("%w (another node's fetch: %s)", ErrNotFound, msg)
		case failAuth:
			return fmt.Errorf("%w (another node's fetch: %s)", ErrAuth, msg)
		case failRateLimited:
			secs, msg, _ := strings.Cut(msg, " ")
			n, _ := strconv.Atoi(secs)
			return &RateLimitError{RetryAfter: time.Duration(max(n, 1)) * time.Second,
				err: fmt.Errorf("another node's fetch: %s", msg)}
		default:
			return fmt.Errorf("%w: another node's fetch failed: %s", ErrUpstream, msg)
		}
	}
	return nil
}

// Response holds upstream response metadata worth keeping.
type Response struct {
	ContentType  string
	ETag         string
	LastModified string
	// Digest is the Docker-Content-Digest header of registries.
	Digest string
	// Size is the Content-Length, or -1.
	Size int64
	// Link is the Link header (registries page tag lists with it).
	Link string
	// Header holds all the response's headers, for those only one format reads (Hex's x-hex-freshness).
	Header http.Header
}

func responseOf(resp *http.Response) Response {
	return Response{
		ContentType:  resp.Header.Get("Content-Type"),
		ETag:         resp.Header.Get("ETag"),
		LastModified: resp.Header.Get("Last-Modified"),
		Digest:       resp.Header.Get("Docker-Content-Digest"),
		Size:         resp.ContentLength,
		Link:         resp.Header.Get("Link"),
		Header:       resp.Header.Clone(),
	}
}

// HTTPClient returns the fetcher's client (its transport honours proxies), for formats that talk to upstream APIs
// beyond downloads, such as a registry's token endpoint.
func (f *Fetcher) HTTPClient() *http.Client { return f.client }

// Fetch downloads a small document such as a registry manifest or tag list into memory, retrying transient
// failures. Bodies over maxSize fail with blob.ErrTooLarge.
func (f *Fetcher) Fetch(ctx context.Context, up Upstream, url string, maxSize int64) (body []byte, meta Response, err error) {
	defer countFetch(up.Label, &err)
	r := f.retrier(ctx, up, url)
	for {
		if err := r.wait(ctx); err != nil {
			return nil, Response{}, err
		}
		resp, err := f.do(ctx, http.MethodGet, up, url, 0, "")
		if err != nil {
			if again, err := r.again(ctx, err, false); !again {
				return nil, Response{}, err
			}
			continue
		}
		r.record(ctx, time.Time{})
		body, err := io.ReadAll(io.LimitReader(resp.Body, maxSize+1))
		_ = resp.Body.Close()
		if err != nil {
			if again, err := r.again(ctx, err, true); !again {
				return nil, Response{}, err
			}
			continue
		}
		if int64(len(body)) > maxSize {
			return nil, Response{}, fmt.Errorf("%w: %s is over %d bytes", blob.ErrTooLarge, redact(url), maxSize)
		}
		return body, responseOf(resp), nil
	}
}

// Head asks for url's headers without downloading it, for checking whether cached mutable metadata is current.
// It is not retried, and fails at once while the upstream's host is backing off from a rate limit: callers fall
// back on what they have cached.
func (f *Fetcher) Head(ctx context.Context, up Upstream, url string) (Response, error) {
	r := f.retrier(ctx, up, url)
	r.flight, r.deadline = false, f.clock.Now()
	if err := r.wait(ctx); err != nil {
		return Response{}, err
	}
	resp, err := f.do(ctx, http.MethodHead, up, url, 0, "")
	if se, ok := rateLimited(err); ok {
		wait := min(se.retryAfter, maxHostBackoff)
		if wait <= 0 {
			wait = rateLimitWait(1)
		}
		r.record(ctx, f.clock.Now().Add(wait))
		return Response{}, &RateLimitError{RetryAfter: wait, err: err}
	}
	r.record(ctx, time.Time{})
	if err != nil {
		return Response{}, err
	}
	_ = resp.Body.Close()
	return responseOf(resp), nil
}

// Download fetches url into an ingested blob upload, retrying transient failures and resuming interrupted bodies
// with Range requests. The caller commits or discards the upload.
func (f *Fetcher) Download(ctx context.Context, up Upstream, url string, exp blob.Expect) (upload *blob.Upload, meta Response, err error) {
	defer countFetch(up.Label, &err)
	r := f.retrier(ctx, up, url)
	for {
		if err := r.wait(ctx); err != nil {
			return nil, Response{}, err
		}
		resp, err := f.get(ctx, up, url, 0, "") //nolint:bodyclose // closed by body.close() below, after resumes
		if err != nil {
			if again, err := r.again(ctx, err, false); !again {
				return nil, Response{}, err
			}
			f.opts.Logger.Info("retrying upstream download", "url", redact(url), "err", err)
			continue
		}
		r.record(ctx, time.Time{})
		meta := responseOf(resp)
		e := exp
		if e.Size < 0 && resp.ContentLength >= 0 {
			e.Size = resp.ContentLength
		}
		body := &resumingBody{f: f, ctx: ctx, up: up, url: url, validator: validator(meta), resp: resp,
			attemptsLeft: f.opts.Attempts - r.tries}
		u, err := f.blobs.Ingest(ctx, body, e)
		body.close()
		if err == nil {
			if r.fi != nil {
				r.fi.downloaded.Store(true)
			}
			return u, meta, nil
		}
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrTooLarge) || ctx.Err() != nil {
			return nil, Response{}, err
		}
		r.tries += body.resumes // resumes count against the attempt budget
		if again, err := r.again(ctx, err, true); !again {
			return nil, Response{}, err
		}
		f.opts.Logger.Info("retrying upstream download", "url", redact(url), "err", err)
	}
}

// validator returns the If-Range value that makes a resume safe: a strong ETag, else Last-Modified, else "" (do
// not resume: without a validator, a changed upstream would splice two versions into one blob).
func validator(m Response) string {
	if m.ETag != "" && !strings.HasPrefix(m.ETag, "W/") {
		return m.ETag
	}
	return m.LastModified
}

type statusError struct {
	code       int
	retryAfter time.Duration
	// page is set when the upstream answered 200 with an error page (see errorPage), handled like code.
	page string
}

func (e *statusError) Error() string {
	if e.page != "" {
		return fmt.Sprintf("upstream returned HTTP 200 with %s instead of the file (handled as HTTP %d)", e.page, e.code)
	}
	return fmt.Sprintf("upstream returned HTTP %d", e.code)
}

func retryable(err error) bool {
	var se *statusError
	if errors.As(err, &se) {
		return se.code == http.StatusTooManyRequests || se.code >= 500
	}
	return !errors.Is(err, ErrNotFound) && !errors.Is(err, ErrAuth) && !errors.Is(err, context.Canceled)
}

func backoff(retry int, err error) time.Duration {
	var se *statusError
	if errors.As(err, &se) && se.retryAfter > 0 {
		return min(se.retryAfter, 30*time.Second)
	}
	return min(time.Duration(1<<min(retry-1, 5))*250*time.Millisecond, 8*time.Second)
}

// get issues one GET, from offset if > 0, and returns the response once headers arrived. The header phase is
// bounded by the upstream timeout; the body by the stall timeout (see stallReader).
func (f *Fetcher) get(ctx context.Context, up Upstream, url string, offset int64, ifRange string) (*http.Response, error) {
	return f.do(ctx, http.MethodGet, up, url, offset, ifRange)
}

// do sends one request, answering one authentication challenge if up.Auth handles it.
func (f *Fetcher) do(ctx context.Context, method string, up Upstream, url string, offset int64, ifRange string) (*http.Response, error) {
	resp, err := f.send(ctx, method, up, url, offset, ifRange)
	var ce *challengeError
	if up.Auth != nil && errors.As(err, &ce) {
		retry, cerr := up.Auth.Challenge(ctx, ce.header)
		if cerr != nil {
			return nil, fmt.Errorf("%w: %w", ErrAuth, cerr)
		}
		if retry {
			resp, err = f.send(ctx, method, up, url, offset, ifRange)
		}
	}
	if errors.As(err, &ce) {
		return nil, fmt.Errorf("%w (HTTP %d)", ErrAuth, http.StatusUnauthorized)
	}
	return resp, err
}

// challengeError is a 401, carrying the challenge for an Authenticator.
type challengeError struct{ header string }

func (e *challengeError) Error() string { return "upstream asked for authentication" }

func (f *Fetcher) send(ctx context.Context, method string, up Upstream, url string, offset int64, ifRange string) (*http.Response, error) {
	timeout := up.Timeout
	if timeout <= 0 {
		timeout = f.opts.Timeout
	}
	reqCtx, cancel := context.WithCancelCause(ctx)
	req, err := http.NewRequestWithContext(WithDialCheck(withRedirectHosts(reqCtx, up.RedirectHosts)), method, url, nil)
	if err != nil {
		cancel(nil)
		return nil, err
	}
	for k, v := range up.Header {
		req.Header[k] = v
	}
	req.Header.Set("User-Agent", "stashyard/"+buildinfo.Version)
	switch {
	case up.Auth != nil:
		up.Auth.Authorize(req)
	case up.Username != "":
		req.SetBasicAuth(up.Username, up.Password)
	case up.Password != "":
		req.Header.Set("Authorization", "Bearer "+up.Password)
	}
	if offset > 0 {
		req.Header.Set("Range", fmt.Sprintf("bytes=%d-", offset))
		if ifRange != "" {
			req.Header.Set("If-Range", ifRange)
		}
	}
	timer := time.AfterFunc(timeout, func() { cancel(fmt.Errorf("no response from upstream within %s", timeout)) })
	metrics.MarkUpstream(ctx)
	start := time.Now()
	resp, err := f.client.Do(req)
	timer.Stop()
	metrics.UpstreamDuration.WithLabelValues(up.Label).Observe(time.Since(start).Seconds())
	result := "error"
	if err == nil {
		result = statusClass(resp.StatusCode)
	}
	metrics.UpstreamRequests.WithLabelValues(up.Label, method, result).Inc()
	if err != nil {
		cause := context.Cause(reqCtx)
		cancel(nil)
		if cause != nil && ctx.Err() == nil {
			return nil, cause
		}
		// The URL may be a post-redirect presigned URL whose query carries a signature.
		var ue *neturl.Error
		if errors.As(err, &ue) {
			ue.URL = redact(ue.URL)
		}
		return nil, err
	}

	ok := resp.StatusCode == http.StatusOK || (offset > 0 && resp.StatusCode == http.StatusPartialContent)
	if !ok {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 4096))
		_ = resp.Body.Close()
		cancel(nil)
		switch resp.StatusCode {
		case http.StatusNotFound, http.StatusGone:
			return nil, fmt.Errorf("%w: %s", ErrNotFound, redact(url))
		case http.StatusUnauthorized:
			if c := resp.Header.Get("WWW-Authenticate"); c != "" && up.Auth != nil {
				return nil, &challengeError{header: c}
			}
			return nil, fmt.Errorf("%w (HTTP %d)", ErrAuth, resp.StatusCode)
		case http.StatusForbidden:
			return nil, fmt.Errorf("%w (HTTP %d)", ErrAuth, resp.StatusCode)
		}
		se := &statusError{code: resp.StatusCode}
		se.retryAfter, _ = parseRetryAfter(resp.Header.Get("Retry-After"), f.clock.Now())
		return nil, se
	}
	resp.Body = &stallReader{rc: resp.Body, cancel: cancel, timeout: f.opts.StallTimeout, minBytes: f.opts.StallMinBytes,
		received: metrics.UpstreamBytes.WithLabelValues(up.Label)}
	if method == http.MethodGet && resp.StatusCode == http.StatusOK {
		if why := errorPage(url, resp); why != "" {
			_ = resp.Body.Close()
			// Only a known rate-limit text is a rate limit. Any other page (a soft 404, a login or captcha page)
			// is a failed attempt like a 502: it must not hold the host back for the rate-limit wait.
			code := http.StatusBadGateway
			if why == pageRateLimit {
				code = http.StatusTooManyRequests
			}
			f.opts.Logger.Warn("upstream answered with an error page instead of the file", "upstream", up.Label,
				"url", redact(url), "page", why, "handled_as", code)
			metrics.UpstreamErrorPages.WithLabelValues(up.Label).Inc()
			se := &statusError{code: code, page: why}
			se.retryAfter, _ = parseRetryAfter(resp.Header.Get("Retry-After"), f.clock.Now())
			return nil, se
		}
	}
	return resp, nil
}

// stallReader cancels the request once the upstream, in timeout of time spent waiting on it in Read, delivers
// fewer than minBytes. Hardening: an upstream that sends a few bytes now and then would otherwise hold the fetch,
// and the clients waiting on it, for as long as it likes. Time between Reads, while the reader is busy elsewhere
// (a slow client downstream, say), is not the upstream's and does not count.
type stallReader struct {
	rc       io.ReadCloser
	cancel   context.CancelCauseFunc
	timeout  time.Duration
	minBytes int64
	received prometheus.Counter
	// waited and moved are the time spent in Read and the bytes delivered since the window last started.
	waited time.Duration
	moved  int64
}

var errStalled = errors.New("upstream download stalled")

func (s *stallReader) Read(p []byte) (int, error) {
	start := time.Now()
	t := time.AfterFunc(s.timeout-s.waited, func() { s.cancel(errStalled) })
	n, err := s.rc.Read(p)
	t.Stop()
	s.received.Add(float64(n))
	s.waited += time.Since(start)
	if s.moved += int64(n); s.moved >= s.minBytes {
		s.waited, s.moved = 0, 0
	}
	return n, err
}

func (s *stallReader) Close() error {
	err := s.rc.Close()
	s.cancel(nil)
	return err
}

// resumingBody reads an upstream response and, if the connection fails mid-body, continues with a Range request
// from the last byte received, as long as the upstream honours it for the same representation.
type resumingBody struct {
	f            *Fetcher
	ctx          context.Context
	up           Upstream
	url          string
	validator    string // If-Range value; empty means the body cannot be resumed safely
	resp         *http.Response
	n            int64
	attemptsLeft int
	resumes      int
}

func (b *resumingBody) Read(p []byte) (int, error) {
	for {
		n, err := b.resp.Body.Read(p)
		b.n += int64(n)
		if err == nil || errors.Is(err, io.EOF) || n > 0 {
			if err != nil && !errors.Is(err, io.EOF) {
				// Return the bytes now; the error resurfaces on the next Read.
				return n, nil
			}
			return n, err
		}
		if b.ctx.Err() != nil || b.attemptsLeft <= 0 || b.validator == "" {
			return 0, err
		}
		b.attemptsLeft--
		b.resumes++
		metrics.UpstreamRetries.WithLabelValues(b.up.Label).Inc()
		b.f.opts.Logger.Info("resuming upstream download", "url", redact(b.url), "offset", b.n, "err", err)
		_ = b.resp.Body.Close()
		resp, rerr := b.f.get(b.ctx, b.up, b.url, b.n, b.validator)
		if rerr != nil {
			return 0, fmt.Errorf("resume after %w: %w", err, rerr)
		}
		if resp.StatusCode != http.StatusPartialContent || !strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", b.n)) {
			_ = resp.Body.Close()
			return 0, fmt.Errorf("upstream cannot resume at byte %d (status %d): %w", b.n, resp.StatusCode, err)
		}
		b.resp = resp
	}
}

func (b *resumingBody) close() { _ = b.resp.Body.Close() }

// statusClass maps an HTTP status code to its class (2xx ... 5xx), the result label of upstream requests.
func statusClass(code int) string {
	if code < 100 || code > 599 {
		return "error"
	}
	return strconv.Itoa(code/100) + "xx"
}

// countFetch counts a finished Fetch or Download by result.
func countFetch(label string, err *error) {
	result := "ok"
	switch {
	case *err == nil:
	case errors.Is(*err, ErrNotFound):
		result = "not_found"
	case errors.Is(*err, ErrAuth):
		result = "auth"
	case errors.Is(*err, ErrRateLimited):
		result = "rate_limited"
	case errors.Is(*err, context.Canceled):
		result = "canceled"
	default:
		result = "error"
	}
	metrics.UpstreamFetches.WithLabelValues(label, result).Inc()
}

// redact drops any query string, which may carry signed tokens, from URLs before logging.
func redact(u string) string {
	if i := strings.IndexByte(u, '?'); i >= 0 {
		return u[:i] + "?…"
	}
	return u
}
