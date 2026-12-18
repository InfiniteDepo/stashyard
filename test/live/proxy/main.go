// SPDX-License-Identifier: Apache-2.0

// Command proxy is the recording forward proxy between the compose stack's nodes and the internet for the live
// upstream tests (requirements §13, layer 6). It intercepts HTTPS with its own certificate authority, which it
// writes to $CA_DIR for the nodes to trust, records every request it forwards, and can cut hosts off to prove that
// a download is served from cache.
//
// Proxy on :3128. Control API on :8080:
//
//	GET  /log?since=N           requests forwarded after sequence number N, as JSON: when each started and ended,
//	                            its status, the error that ended it and how much of the body reached the client
//	POST /cut?hosts=a,b         refuse requests to these hosts and their subdomains with 502 ("" restores)
//	POST /shield?on=1           while on, a GET or HEAD the upstream answers with 429 or 503 is retried here,
//	                            after its Retry-After (or a backoff), for up to shieldWait, before it is answered:
//	                            the nodes see an upstream that does not rate limit (on=0 turns it off). Each wait
//	                            is at most shieldMaxDelay (a minute), even when Retry-After asks for longer: the
//	                            request is then tried early, and if still limited, waited for again

//	GET  /healthz
//
// "proxy health" exits 0 when the control API answers (the compose health check).
package main

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/http/httputil"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

// entry is one forwarded request. It is logged when the response headers arrive (or the request fails), and
// completed when the body ends: Bytes is what was read from the upstream, Length the Content-Length (-1 if unknown),
// Complete whether the body was read to its end, and Error why the request or its body failed. A request whose body
// is still streaming has a zero End.
type entry struct {
	Seq      int64     `json:"seq"`
	Time     time.Time `json:"time"`
	Start    time.Time `json:"start"`
	End      time.Time `json:"end"`
	Method   string    `json:"method"`
	Host     string    `json:"host"`
	Path     string    `json:"path"`
	Query    string    `json:"query,omitempty"`
	Status   int       `json:"status"`
	Cut      bool      `json:"cut,omitempty"`
	Error    string    `json:"error,omitempty"`
	Length   int64     `json:"length"`
	Bytes    int64     `json:"bytes"`
	Complete bool      `json:"complete"`
	// Shielded is how many 429 or 503 answers the proxy retried itself for this request (POST /shield).
	Shielded int `json:"shielded,omitempty"`
}

// shieldWait bounds how long the shield retries one request, and shieldMaxDelay one wait between its attempts.
const (
	shieldWait     = 5 * time.Minute
	shieldMaxDelay = time.Minute
)

// shieldedKey is the request context key of the *int counting the attempts the shield retried.
type shieldedKey struct{}

// startKey is the request context key of the time the proxy received the request.
type startKey struct{}

type proxy struct {
	caCert *x509.Certificate
	caKey  *ecdsa.PrivateKey
	leafMu sync.Mutex
	leaves map[string]*tls.Certificate

	mu  sync.Mutex
	seq int64
	log []entry
	cut []string
	// shield is whether upstream rate limits are retried here (POST /shield).
	shield bool
	fwd    *httputil.ReverseProxy
	tlsc   *tls.Config
}

func main() {
	if len(os.Args) > 1 && os.Args[1] == "health" {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		req, _ := http.NewRequestWithContext(ctx, http.MethodGet, "http://127.0.0.1:8080/healthz", nil)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			os.Exit(1)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			os.Exit(1)
		}
		return
	}
	p, err := newProxy()
	if err != nil {
		log.Fatal(err)
	}
	dir := os.Getenv("CA_DIR")
	if dir == "" {
		dir = "/ca"
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: p.caCert.Raw})
	if err := os.WriteFile(filepath.Join(dir, "stashyard-live-ca.pem"), caPEM, 0o644); err != nil { //nolint:gosec // G306: a public certificate
		log.Fatal(err)
	}
	go func() {
		srv := &http.Server{Addr: ":8080", Handler: p.control(), ReadHeaderTimeout: 10 * time.Second}
		log.Fatal(srv.ListenAndServe())
	}()
	srv := &http.Server{Addr: ":3128", Handler: p, ReadHeaderTimeout: 30 * time.Second}
	log.Print("recording proxy on :3128, control API on :8080")
	log.Fatal(srv.ListenAndServe())
}

func newProxy() (*proxy, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Stashyard live test proxy CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(7 * 24 * time.Hour),
		IsCA:                  true,
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, err
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		return nil, err
	}
	p := &proxy{caCert: cert, caKey: key, leaves: map[string]*tls.Certificate{}}
	p.tlsc = &tls.Config{MinVersion: tls.VersionTLS12, NextProtos: []string{"http/1.1"},
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) { return p.leaf(hello.ServerName) }}
	p.fwd = &httputil.ReverseProxy{
		Rewrite: func(r *httputil.ProxyRequest) {},
		Transport: &shieldTransport{p: p, rt: &http.Transport{
			Proxy:               nil,
			ForceAttemptHTTP2:   true,
			DisableCompression:  true,
			MaxIdleConnsPerHost: 32,
			TLSHandshakeTimeout: 30 * time.Second,
		}},
		FlushInterval: 100 * time.Millisecond,
		ModifyResponse: func(res *http.Response) error {
			i := p.record(res.Request, res.StatusCode, false, "")
			p.mu.Lock()
			p.log[i].Length = res.ContentLength
			if n, ok := res.Request.Context().Value(shieldedKey{}).(*int); ok {
				p.log[i].Shielded = *n
			}
			p.mu.Unlock()
			res.Body = &countingBody{rc: res.Body, p: p, i: i}
			return nil
		},
		ErrorHandler: func(w http.ResponseWriter, r *http.Request, err error) {
			i := p.record(r, http.StatusBadGateway, false, err.Error())
			if n, ok := r.Context().Value(shieldedKey{}).(*int); ok && *n > 0 {
				p.mu.Lock()
				p.log[i].Shielded = *n // the attempts retried before the one that failed
				p.mu.Unlock()
			}
			log.Printf("%s %q: %v", r.Method, r.URL.Host+r.URL.Path, err) //nolint:gosec // G706: quoted, test-only log
			w.WriteHeader(http.StatusBadGateway)
		},
	}
	return p, nil
}

// leaf returns a certificate for host signed by the proxy's CA.
func (p *proxy) leaf(host string) (*tls.Certificate, error) {
	if host == "" {
		return nil, errors.New("no server name")
	}
	p.leafMu.Lock()
	defer p.leafMu.Unlock()
	if c, ok := p.leaves[host]; ok {
		return c, nil
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	serial, _ := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 62))
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: host},
		DNSNames:     []string{host},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(7 * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, p.caCert, &key.PublicKey, p.caKey)
	if err != nil {
		return nil, err
	}
	c := &tls.Certificate{Certificate: [][]byte{der, p.caCert.Raw}, PrivateKey: key}
	p.leaves[host] = c
	return c, nil
}

// record logs a request and returns its index in the log. A request that failed (errMsg set) or was cut off ends
// here; one with a response ends when countingBody closes.
func (p *proxy) record(r *http.Request, status int, cut bool, errMsg string) int {
	now := time.Now().UTC()
	start, ok := r.Context().Value(startKey{}).(time.Time)
	if !ok {
		start = now
	}
	e := entry{Time: now, Start: start.UTC(), Method: r.Method, Host: r.URL.Hostname(), Path: r.URL.Path,
		Query: r.URL.RawQuery, Status: status, Cut: cut, Error: errMsg, Length: -1}
	if cut || errMsg != "" {
		e.End = now
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.seq++
	e.Seq = p.seq
	p.log = append(p.log, e)
	return len(p.log) - 1
}

// countingBody counts the bytes of an upstream response body and completes its log entry when it is closed.
type countingBody struct {
	rc       io.ReadCloser
	p        *proxy
	i        int
	n        int64
	complete bool
	err      error
	once     sync.Once
}

func (b *countingBody) Read(buf []byte) (int, error) {
	n, err := b.rc.Read(buf)
	b.n += int64(n)
	switch {
	case errors.Is(err, io.EOF):
		b.complete = true
	case err != nil && b.err == nil:
		b.err = err
	}
	return n, err
}

func (b *countingBody) Close() error {
	b.once.Do(func() {
		b.p.mu.Lock()
		e := &b.p.log[b.i]
		e.End, e.Bytes, e.Complete = time.Now().UTC(), b.n, b.complete
		if b.err != nil {
			e.Error = b.err.Error()
		}
		b.p.mu.Unlock()
	})
	return b.rc.Close()
}

func (p *proxy) isCut(host string) bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, h := range p.cut {
		if host == h || strings.HasSuffix(host, "."+h) {
			return true
		}
	}
	return false
}

// ServeHTTP handles CONNECT tunnels (intercepted) and plain proxied requests.
func (p *proxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodConnect {
		p.tunnel(w, r)
		return
	}
	if r.URL.Host == "" {
		http.Error(w, "this is a forward proxy", http.StatusBadRequest)
		return
	}
	p.forward(w, r)
}

func (p *proxy) forward(w http.ResponseWriter, r *http.Request) {
	ctx := context.WithValue(r.Context(), startKey{}, time.Now())
	r = r.WithContext(context.WithValue(ctx, shieldedKey{}, new(int)))
	if p.isCut(r.URL.Hostname()) {
		p.record(r, http.StatusBadGateway, true, "")
		http.Error(w, "upstream cut off by the live test proxy", http.StatusBadGateway)
		return
	}
	p.fwd.ServeHTTP(w, r)
}

// tunnel answers a CONNECT, terminates TLS with a certificate for the target and serves the requests inside.
func (p *proxy) tunnel(w http.ResponseWriter, r *http.Request) {
	target := r.Host
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "cannot hijack", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		_ = conn.Close()
		return
	}
	tconn := tls.Server(conn, p.tlsc)
	hctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	if err := tconn.HandshakeContext(hctx); err != nil {
		log.Printf("TLS handshake for %q: %v", target, err) //nolint:gosec // G706: quoted, test-only log
		_ = tconn.Close()
		return
	}
	host, port, err := net.SplitHostPort(target)
	if err != nil {
		host, port = target, "443"
	}
	if port != "443" {
		host = net.JoinHostPort(host, port)
	}
	srv := &http.Server{ReadHeaderTimeout: 30 * time.Second, Handler: http.HandlerFunc(func(w http.ResponseWriter, in *http.Request) {
		in.URL.Scheme = "https"
		in.URL.Host = host
		p.forward(w, in)
	})}
	_ = srv.Serve(newOneConn(tconn))
}

// oneConn is a listener that yields one connection and ends when it closes.
type oneConn struct {
	conn net.Conn
	done chan struct{}
	next chan net.Conn
}

type closeConn struct {
	net.Conn
	once sync.Once
	done chan struct{}
}

func (c *closeConn) Close() error {
	c.once.Do(func() { close(c.done) })
	return c.Conn.Close()
}

func newOneConn(c net.Conn) *oneConn {
	l := &oneConn{conn: c, done: make(chan struct{}), next: make(chan net.Conn, 1)}
	l.next <- &closeConn{Conn: c, done: l.done}
	return l
}

func (l *oneConn) Accept() (net.Conn, error) {
	select {
	case c := <-l.next:
		return c, nil
	case <-l.done:
		return nil, net.ErrClosed
	}
}

func (l *oneConn) Close() error   { return nil }
func (l *oneConn) Addr() net.Addr { return l.conn.LocalAddr() }

func (p *proxy) shielded() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.shield
}

// shieldTransport is the upstream transport. While the shield is on (POST /shield), it retries a GET or HEAD that
// the upstream answers with 429 or 503 (rate limiting the runner's address, which every request of a CI run shares)
// after the upstream's Retry-After, or a growing backoff without one, for up to shieldWait; the request is logged
// once, with its final answer and how many attempts were retried. The nodes then see an upstream that does not rate
// limit, so a test of what they send it (single-flight) does not depend on the upstream's limits; how the nodes
// handle a rate limit is tested in internal/remote (ratelimit_test.go).
type shieldTransport struct {
	p  *proxy
	rt http.RoundTripper
}

func (s *shieldTransport) RoundTrip(r *http.Request) (*http.Response, error) {
	res, err := s.rt.RoundTrip(r)
	if r.Method != http.MethodGet && r.Method != http.MethodHead {
		return res, err
	}
	deadline := time.Now().Add(shieldWait)
	for n := 1; err == nil && (res.StatusCode == http.StatusTooManyRequests || res.StatusCode == http.StatusServiceUnavailable); n++ {
		if !s.p.shielded() {
			return res, nil
		}
		wait := retryAfter(res.Header.Get("Retry-After"), time.Now())
		if wait <= 0 {
			wait = time.Second << min(n-1, 5)
		}
		wait = min(wait, shieldMaxDelay)
		if time.Now().Add(wait).After(deadline) {
			return res, nil
		}
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		_ = res.Body.Close()
		log.Printf("shield: %s %q answered %d; retrying in %v", r.Method, r.URL.Host+r.URL.Path, res.StatusCode, wait) //nolint:gosec // G706: quoted, test-only log
		if c, ok := r.Context().Value(shieldedKey{}).(*int); ok {
			*c = n
		}
		t := time.NewTimer(wait)
		select {
		case <-r.Context().Done():
			t.Stop()
			return nil, r.Context().Err()
		case <-t.C:
		}
		res, err = s.rt.RoundTrip(r)
	}
	return res, err
}

// retryAfter parses a Retry-After header, in seconds or as an HTTP date, as a wait from now; 0 if absent or past.
func retryAfter(v string, now time.Time) time.Duration {
	if v == "" {
		return 0
	}
	if secs, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
		return max(time.Duration(secs)*time.Second, 0)
	}
	if t, err := http.ParseTime(v); err == nil {
		return max(t.Sub(now), 0)
	}
	return 0
}

func (p *proxy) control() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("GET /log", func(w http.ResponseWriter, r *http.Request) {
		since, _ := strconv.ParseInt(r.URL.Query().Get("since"), 10, 64)
		p.mu.Lock()
		out := []entry{}
		for _, e := range p.log {
			if e.Seq > since {
				out = append(out, e)
			}
		}
		p.mu.Unlock()
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(out)
	})
	mux.HandleFunc("POST /shield", func(w http.ResponseWriter, r *http.Request) {
		on := r.URL.Query().Get("on") == "1"
		p.mu.Lock()
		p.shield = on
		p.mu.Unlock()
		log.Printf("shield: %v", on) //nolint:gosec // G706: a bool, test-only log
		w.WriteHeader(http.StatusNoContent)
	})
	mux.HandleFunc("POST /cut", func(w http.ResponseWriter, r *http.Request) {
		var hosts []string
		for h := range strings.SplitSeq(r.URL.Query().Get("hosts"), ",") {
			if h = strings.TrimSpace(h); h != "" {
				hosts = append(hosts, h)
			}
		}
		p.mu.Lock()
		p.cut = hosts
		p.mu.Unlock()
		log.Printf("cut: %v", hosts)
		w.WriteHeader(http.StatusNoContent)
	})
	return mux
}
