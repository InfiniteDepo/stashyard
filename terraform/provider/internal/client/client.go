// SPDX-License-Identifier: Apache-2.0

// Package client is the provider's Stashyard API client. The request and response models in internal/apimodel are
// generated from api/openapi.yaml (scripts/generate.sh); this file is the transport: authentication, retries on
// 429 (and 503 for requests that are safe to repeat), and errors that carry the server's request ID.
package client

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

// Options is what the provider block configures.
type Options struct {
	// URL is the server's base URL, such as https://registry.example.org.
	URL string
	// Token is an API key (sy_...), sent as a bearer token. Set Token or Username and Password.
	Token string
	// Username and Password are a local or LDAP account, sent with HTTP basic auth.
	Username string
	Password string
	// CACertFile is a PEM file of extra CA certificates to trust.
	CACertFile string
	// InsecureSkipVerify turns TLS certificate checks off.
	InsecureSkipVerify bool
	// Timeout bounds each HTTP request (each attempt).
	Timeout time.Duration
	// MaxRetries is how many times a request is retried: see Do for which answers are.
	MaxRetries int
	// UserAgent is sent with every request.
	UserAgent string
}

// Client calls the Stashyard API.
type Client struct {
	base       *url.URL
	http       *http.Client
	auth       func(*http.Request)
	userAgent  string
	maxRetries int
	// sleep waits between retries; tests replace it.
	sleep func(context.Context, time.Duration) error
	// maxWait caps one wait between retries, also one a Retry-After asks for.
	maxWait time.Duration
}

// New returns a client for cfg.
func New(cfg Options) (*Client, error) {
	u, err := url.Parse(strings.TrimRight(cfg.URL, "/"))
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return nil, fmt.Errorf("url %q must be an absolute http or https URL", cfg.URL)
	}
	if u.User != nil {
		return nil, errors.New("url must not hold credentials: set token, or username and password")
	}
	tlsConfig := &tls.Config{MinVersion: tls.VersionTLS12, InsecureSkipVerify: cfg.InsecureSkipVerify} //nolint:gosec // opt-in, documented
	if cfg.CACertFile != "" {
		pem, err := os.ReadFile(cfg.CACertFile)
		if err != nil {
			return nil, fmt.Errorf("reading ca_cert_file: %w", err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("ca_cert_file %s holds no PEM certificate", cfg.CACertFile)
		}
		tlsConfig.RootCAs = pool
	}
	tr := http.DefaultTransport.(*http.Transport).Clone()
	tr.TLSClientConfig = tlsConfig
	timeout := cfg.Timeout
	if timeout <= 0 {
		timeout = 60 * time.Second
	}
	c := &Client{
		base:       u,
		http:       &http.Client{Transport: tr, Timeout: timeout},
		userAgent:  cfg.UserAgent,
		maxRetries: cfg.MaxRetries,
		sleep:      sleepCtx,
		maxWait:    30 * time.Second,
	}
	switch {
	case cfg.Token != "":
		token := cfg.Token
		c.auth = func(r *http.Request) { r.Header.Set("Authorization", "Bearer "+token) }
	case cfg.Username != "":
		user, pass := cfg.Username, cfg.Password
		c.auth = func(r *http.Request) { r.SetBasicAuth(user, pass) }
	default:
		c.auth = func(*http.Request) {}
	}
	return c, nil
}

func sleepCtx(ctx context.Context, d time.Duration) error {
	t := time.NewTimer(d)
	defer t.Stop()
	select {
	case <-ctx.Done():
		return ctx.Err()
	case <-t.C:
		return nil
	}
}

// Error is an error answer of the API. Its message is the server's (#96: server errors are generic, so the request
// ID is what finds the details in the server log).
type Error struct {
	Method    string
	Path      string
	Status    int
	Message   string
	RequestID string
}

func (e *Error) Error() string {
	msg := e.Message
	if msg == "" {
		msg = strings.ToLower(http.StatusText(e.Status))
	}
	s := fmt.Sprintf("%s %s: %d: %s", e.Method, e.Path, e.Status, msg)
	// The server puts the request ID in withheld messages already; add it when it does not.
	if e.RequestID != "" && !strings.Contains(msg, e.RequestID) {
		s += " (request ID " + e.RequestID + ")"
	}
	return s
}

// IsNotFound reports whether err is a 404 answer.
func IsNotFound(err error) bool {
	var e *Error
	return errors.As(err, &e) && e.Status == http.StatusNotFound
}

// Do sends a request with in as its JSON body (unless nil) and decodes the JSON answer into out (unless nil).
// Answers 429 are retried for every method, with a backoff that honours Retry-After: the server
// refused the request before doing anything. Answers 503, and requests that could not connect,
// are retried only for methods that are safe to repeat: during a database failover the server
// can answer 503 after a create has committed, and repeating a POST would create a second token
// or fail with a conflict.
func (c *Client) Do(ctx context.Context, method, path string, query url.Values, in, out any) error {
	var body []byte
	if in != nil {
		var err error
		if body, err = json.Marshal(in); err != nil {
			return fmt.Errorf("encoding the request: %w", err)
		}
	}
	// path is escaped already (Seg).
	full := c.base.String() + path
	if q := query.Encode(); q != "" {
		full += "?" + q
	}
	for attempt := 0; ; attempt++ {
		req, err := http.NewRequestWithContext(ctx, method, full, bytes.NewReader(body))
		if err != nil {
			return err
		}
		if in != nil {
			req.Header.Set("Content-Type", "application/json")
		}
		req.Header.Set("Accept", "application/json")
		if c.userAgent != "" {
			req.Header.Set("User-Agent", c.userAgent)
		}
		c.auth(req)
		resp, err := c.http.Do(req)
		var wait time.Duration
		retry := false
		if err != nil {
			retry = idempotent(method)
			if !retry || attempt >= c.maxRetries || ctx.Err() != nil {
				return fmt.Errorf("%s %s: %w", method, path, err)
			}
		} else {
			if resp.StatusCode == http.StatusTooManyRequests ||
				resp.StatusCode == http.StatusServiceUnavailable && idempotent(method) {
				retry = attempt < c.maxRetries
				wait = retryAfter(resp.Header.Get("Retry-After"))
			}
			if !retry {
				return decode(resp, method, path, out)
			}
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
		}
		if wait <= 0 {
			wait = backoff(attempt)
		}
		if wait > c.maxWait {
			wait = c.maxWait
		}
		if err := c.sleep(ctx, wait); err != nil {
			return err
		}
	}
}

// idempotent reports whether a request with method can be repeated without changing the result.
// PATCH qualifies here: every PATCH in the API sets fields to the given values.
func idempotent(method string) bool {
	switch method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodPatch, http.MethodDelete:
		return true
	}
	return false
}

// backoff is the wait before retry attempt+1 without a Retry-After: 1s, 2s, 4s... with jitter.
func backoff(attempt int) time.Duration {
	d := time.Second << min(attempt, 5)
	return d/2 + time.Duration(rand.Int64N(int64(d/2))) //nolint:gosec // jitter, not security
}

// retryAfter parses a Retry-After header: seconds or an HTTP date. Zero when absent or unparsable.
func retryAfter(v string) time.Duration {
	if v == "" {
		return 0
	}
	if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil && n >= 0 {
		return time.Duration(n) * time.Second
	}
	if t, err := http.ParseTime(v); err == nil {
		return time.Until(t)
	}
	return 0
}

func decode(resp *http.Response, method, path string, out any) error {
	defer func() { _ = resp.Body.Close() }()
	data, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("%s %s: reading the answer: %w", method, path, err)
	}
	if resp.StatusCode < 200 || resp.StatusCode > 299 {
		e := &Error{Method: method, Path: path, Status: resp.StatusCode, RequestID: resp.Header.Get("X-Request-Id")}
		var body struct {
			Error string `json:"error"`
		}
		if json.Unmarshal(data, &body) == nil {
			e.Message = body.Error
		}
		return e
	}
	if out == nil || len(bytes.TrimSpace(data)) == 0 {
		return nil
	}
	if err := json.Unmarshal(data, out); err != nil {
		return fmt.Errorf("%s %s: decoding the answer: %w", method, path, err)
	}
	return nil
}

// Seg escapes one path segment, such as a repository or user name.
func Seg(s string) string { return url.PathEscape(s) }
