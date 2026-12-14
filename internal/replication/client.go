// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// Client timeouts.
const (
	// docTimeout bounds a tell (tell.go) sent detached from the request that made it.
	docTimeout = time.Minute
	// blobAttempts bounds the requests one blob transfer makes, resumes included.
	blobAttempts = 5
	// maxDoc bounds a document read from a home.
	maxDoc = 64 << 20
)

// PeerError is an error answer of a home's replication API.
type PeerError struct {
	Status  int
	Code    string
	Message string
}

func (e *PeerError) Error() string {
	if e.Code != "" {
		return fmt.Sprintf("home answered %d %s: %s", e.Status, e.Code, e.Message)
	}
	return fmt.Sprintf("home answered %d: %s", e.Status, e.Message)
}

// resync reports whether the answer means the replica's cursor is no good and it must resync from a snapshot: a
// 410 (cursor_expired, snapshot_required, cursor_mismatch, feed_changed), a cursor past the head, or the repository
// replaced at the home.
func (e *PeerError) resync() bool {
	if e.Code == CodeEpochSuperseded {
		return false
	}
	return e.Status == http.StatusGone ||
		(e.Status == http.StatusConflict && (e.Code == CodeCursorAhead || e.Code == CodeRepositoryReplaced))
}

// errRedirect: replication never follows a redirect, which could send the replication key elsewhere.
var errRedirect = errors.New("the home answered with a redirect; replication does not follow redirects: set the peer's url to where the home serves")

// peerConn is how to reach a home: its URL, the key it made for this site, and the certificate it must present.
type peerConn struct {
	ID     int64
	Name   string
	URL    string
	CACert string // PEM certificates trusted instead of the system's roots, or ""
	Pin    string // pinned SHA-256 of the leaf certificate (hex), or ""
	Secret string
}

// client calls a home's replication API.
type client struct {
	conn  peerConn
	http  *http.Client
	blobs *blob.Store
	// timeout is Options.PeerTimeout: connecting, waiting for an answer's headers, and a blob transfer that delivers
	// no bytes (then resumed with a range) each get this long; a document request as a whole twice as long.
	timeout time.Duration
	// lastContact is when the home last answered (UnixNano), for the gauge; blob downloads set it concurrently.
	lastContact atomic.Int64
}

// certPool parses PEM certificates into a pool: at least one, and nothing else.
func certPool(pemData string) (*x509.CertPool, error) {
	pool := x509.NewCertPool()
	rest := []byte(pemData)
	n := 0
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		if b.Type != "CERTIFICATE" {
			return nil, fmt.Errorf("a PEM block of type %q, not CERTIFICATE", b.Type)
		}
		c, err := x509.ParseCertificate(b.Bytes)
		if err != nil {
			return nil, fmt.Errorf("certificate %d: %w", n+1, err)
		}
		pool.AddCert(c)
		n++
	}
	if n == 0 || len(bytes.TrimSpace(rest)) > 0 {
		return nil, errors.New("not PEM certificates (-----BEGIN CERTIFICATE----- ...)")
	}
	return pool, nil
}

// newClient returns a client for conn. clientCert, if set, is presented for mTLS. The home's certificate is always
// verified, its chain and its name: against conn.CACert if set (the home's self-signed certificate or its CA), else
// the system's roots. A pin is checked in addition.
func newClient(conn peerConn, clientCert *tls.Certificate, blobs *blob.Store, timeout time.Duration) (*client, error) {
	if timeout <= 0 {
		timeout = DefaultPeerTimeout
	}
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	if clientCert != nil {
		cfg.Certificates = []tls.Certificate{*clientCert}
	}
	if conn.CACert != "" {
		pool, err := certPool(conn.CACert)
		if err != nil {
			return nil, fmt.Errorf("the CA certificate: %w", err)
		}
		cfg.RootCAs = pool
	}
	if conn.Pin != "" {
		pin, err := hex.DecodeString(conn.Pin)
		if err != nil || len(pin) != sha256.Size {
			return nil, errors.New("the pinned certificate is not a SHA-256 in hex (64 digits)")
		}
		cfg.VerifyConnection = func(cs tls.ConnectionState) error {
			if len(cs.PeerCertificates) == 0 {
				return errors.New("replication: the home presented no certificate")
			}
			sum := sha256.Sum256(cs.PeerCertificates[0].Raw)
			if subtle.ConstantTimeCompare(sum[:], pin) != 1 {
				return fmt.Errorf("replication: the home's certificate (sha256 %x) is not the one pinned for peer %s", sum, conn.Name)
			}
			return nil
		}
	}
	tr := &http.Transport{
		Proxy:                 http.ProxyFromEnvironment,
		DialContext:           (&net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}).DialContext,
		TLSClientConfig:       cfg,
		ForceAttemptHTTP2:     true,
		MaxIdleConnsPerHost:   16,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   timeout,
		ResponseHeaderTimeout: timeout,
		DisableCompression:    true,
	}
	return &client{conn: conn, blobs: blobs, timeout: timeout, http: &http.Client{Transport: tr,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

func (c *client) close() { c.http.CloseIdleConnections() }

// request sends a GET of path (under /api/replication/v1) with query q.
func (c *client) request(ctx context.Context, path string, q url.Values, header http.Header) (*http.Response, error) {
	u := c.conn.URL + "/api/replication/v1" + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	for k, v := range header {
		req.Header[k] = v
	}
	req.Header.Set("Authorization", "Bearer "+c.conn.Secret)
	req.Header.Set(HeaderProtocol, strconv.Itoa(Protocol))
	req.Header.Set("User-Agent", "stashyard/"+buildinfo.Version+" replication")
	resp, err := c.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		_ = resp.Body.Close()
		return nil, errRedirect
	}
	if resp.StatusCode < 500 && resp.StatusCode != http.StatusUnauthorized {
		c.lastContact.Store(time.Now().UnixNano())
	}
	if resp.StatusCode >= 300 {
		defer func() { _ = resp.Body.Close() }()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		var eb ErrorBody
		if json.Unmarshal(b, &eb) != nil || eb.Error == "" {
			eb.Error = strings.TrimSpace(string(b))
			if len(eb.Error) > 200 {
				eb.Error = eb.Error[:200]
			}
		}
		return nil, &PeerError{Status: resp.StatusCode, Code: eb.Code, Message: eb.Error}
	}
	if v := resp.Header.Get(HeaderProtocol); v != "" && v != strconv.Itoa(Protocol) {
		_ = resp.Body.Close()
		return nil, fmt.Errorf("%w: the home speaks replication protocol %s, this site %d", errVersion, v, Protocol)
	}
	return resp, nil
}

// errVersion: the home speaks another protocol version, or sent an event type this site does not know. The replica
// stops and alerts: upgrade replicas before their home.
var errVersion = errors.New("replication: protocol version skew")

// get decodes the JSON document at path into out.
func (c *client) get(ctx context.Context, path string, q url.Values, out any) error {
	ctx, cancel := context.WithTimeout(ctx, 2*c.timeout)
	defer cancel()
	resp, err := c.request(ctx, path, q, nil)
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	b, err := io.ReadAll(io.LimitReader(resp.Body, maxDoc+1))
	if err != nil {
		return err
	}
	if len(b) > maxDoc {
		return fmt.Errorf("replication: a document from the home exceeds %d bytes", maxDoc)
	}
	return json.NewDecoder(bytes.NewReader(b)).Decode(out)
}

func repoPath(name string) string { return "/repositories/" + url.PathEscape(name) }

func (c *client) info(ctx context.Context) (*Info, error) {
	var in Info
	return &in, c.get(ctx, "/info", nil, &in)
}

func (c *client) repository(ctx context.Context, name, uid string) (*RepositoryDoc, error) {
	q := url.Values{}
	if uid != "" {
		q.Set("uid", uid)
	}
	var d RepositoryDoc
	return &d, c.get(ctx, repoPath(name), q, &d)
}

// filterQuery adds a replica's include and exclude patterns.
func filterQuery(q url.Values, include, exclude []string) url.Values {
	for _, p := range include {
		q.Add("include", p)
	}
	for _, p := range exclude {
		q.Add("exclude", p)
	}
	return q
}

// feedArgs are the parameters of a feed request.
type feedArgs struct {
	uid, feedID      string
	after, last      int64
	fingerprint      string
	include, exclude []string
	limit            int
	// epoch is the home's repository epoch the replica has seen: a home whose repository is at a lower one was
	// superseded by a promotion, and answers 409 epoch_superseded.
	epoch int64
	// promotion, with epoch, tells the home of a promotion at that epoch instead (tell.go).
	promotion string
}

func (c *client) feed(ctx context.Context, name string, a feedArgs) (*FeedPage, error) {
	q := filterQuery(url.Values{"uid": {a.uid}, "after": {strconv.FormatInt(a.after, 10)}}, a.include, a.exclude)
	if a.feedID != "" {
		q.Set("feedId", a.feedID)
	}
	if a.last > 0 {
		q.Set("last", strconv.FormatInt(a.last, 10))
		q.Set("fingerprint", a.fingerprint)
	}
	if a.limit > 0 {
		q.Set("limit", strconv.Itoa(a.limit))
	}
	if a.epoch > 0 {
		q.Set("epoch", strconv.FormatInt(a.epoch, 10))
	}
	if a.promotion != "" {
		q.Set("promotion", a.promotion)
	}
	var p FeedPage
	return &p, c.get(ctx, repoPath(name)+"/feed", q, &p)
}

// snapshot reads a page of the home's snapshot; epoch, if set, is the home's repository epoch the replica has seen
// (see feedArgs).
func (c *client) snapshot(ctx context.Context, name, uid, feedID, after string, include, exclude []string, epoch int64) (*SnapshotPage, error) {
	q := filterQuery(url.Values{}, include, exclude)
	if uid != "" {
		q.Set("uid", uid)
	}
	if feedID != "" {
		q.Set("feedId", feedID)
	}
	if after != "" {
		q.Set("after", after)
	}
	if epoch > 0 {
		q.Set("epoch", strconv.FormatInt(epoch, 10))
	}
	var p SnapshotPage
	return &p, c.get(ctx, repoPath(name)+"/snapshot", q, &p)
}

// record returns the home's current record of path, or nil if the home has no artifact there.
func (c *client) record(ctx context.Context, name, uid, path string) (*RecordDoc, error) {
	var d RecordDoc
	err := c.get(ctx, repoPath(name)+"/record", url.Values{"uid": {uid}, "path": {path}}, &d)
	var pe *PeerError
	if errors.As(err, &pe) && pe.Status == http.StatusNotFound && pe.Code == CodeNotFound &&
		strings.HasPrefix(pe.Message, "artifact ") {
		return &RecordDoc{}, nil
	}
	return &d, err
}

func (c *client) signing(ctx context.Context, name, uid, feedID string) (*SigningDoc, error) {
	var d SigningDoc
	return &d, c.get(ctx, repoPath(name)+"/signing", url.Values{"uid": {uid}, "feedId": {feedID}}, &d)
}

// blob downloads a blob into an upload verified against digest and size (blob.Expect): content that does not match
// is never committed (blob.ErrDigestMismatch). An interrupted transfer resumes with a range request.
func (c *client) blob(ctx context.Context, name, uid, digest string, size int64) (*blob.Upload, error) {
	body := &resuming{c: c, ctx: ctx, path: repoPath(name) + "/blobs/" + url.PathEscape(digest), uid: uid, size: size}
	defer body.close()
	return c.blobs.Ingest(ctx, body, blob.Expect{Digest: digest, Size: size})
}

// resuming reads a blob from the home, resuming with a range request after a failed or stalled read.
type resuming struct {
	c        *client
	ctx      context.Context
	path     string
	uid      string
	size     int64
	n        int64
	tries    int
	body     io.ReadCloser
	cancel   context.CancelFunc
	deadline *time.Timer
}

func (r *resuming) open() error {
	if r.tries >= blobAttempts {
		return fmt.Errorf("replication: gave up on a blob transfer after %d attempts", r.tries)
	}
	r.tries++
	ctx, cancel := context.WithCancel(r.ctx)
	h := http.Header{}
	if r.n > 0 {
		h.Set("Range", fmt.Sprintf("bytes=%d-", r.n))
	}
	resp, err := r.c.request(ctx, r.path, url.Values{"uid": {r.uid}}, h)
	if err != nil {
		cancel()
		return err
	}
	if r.n > 0 && (resp.StatusCode != http.StatusPartialContent ||
		!strings.HasPrefix(resp.Header.Get("Content-Range"), fmt.Sprintf("bytes %d-", r.n))) {
		_ = resp.Body.Close()
		cancel()
		return fmt.Errorf("replication: the home cannot resume the blob at byte %d (status %d)", r.n, resp.StatusCode)
	}
	r.body, r.cancel = resp.Body, cancel
	r.deadline = time.AfterFunc(r.c.timeout, cancel)
	return nil
}

func (r *resuming) Read(p []byte) (int, error) {
	for {
		if r.n >= r.size {
			return 0, io.EOF
		}
		if r.body == nil {
			if err := r.open(); err != nil {
				return 0, err
			}
		}
		n, err := r.body.Read(p)
		if n > 0 {
			r.deadline.Reset(r.c.timeout)
			r.n += int64(n)
			metrics.ReplicationReceivedBytes.Add(float64(n))
			return n, nil
		}
		if err == io.EOF && r.n >= r.size {
			return 0, io.EOF
		}
		if r.ctx.Err() != nil {
			return 0, r.ctx.Err()
		}
		// Cut short or stalled: resume from where it stopped.
		r.close()
		if err == nil {
			err = io.ErrUnexpectedEOF
		}
		if r.tries >= blobAttempts {
			return 0, fmt.Errorf("replication: blob transfer: %w", err)
		}
	}
}

func (r *resuming) close() {
	if r.deadline != nil {
		r.deadline.Stop()
	}
	if r.body != nil {
		_ = r.body.Close()
		r.body = nil
	}
	if r.cancel != nil {
		r.cancel()
		r.cancel = nil
	}
}
