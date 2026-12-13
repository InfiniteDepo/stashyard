// SPDX-License-Identifier: Apache-2.0

package export

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const sasSig = "c2VjcmV0LXNpZ25hdHVyZQ" // the signature of the test SAS token; it must never be shown

func TestRedact(t *testing.T) {
	ue := &url.Error{Op: "Put", URL: "http://127.0.0.1:1/acct/exports/f.txt?sv=2024-08-04&sig=" + sasSig,
		Err: errors.New("connect: connection refused")}
	for _, err := range []error{
		ue,
		fmt.Errorf("export target t (azure container c of account acct): %w", ue),
		permanent{fmt.Errorf("wrapped: %w", ue)},
		errors.Join(errors.New("first"), ue),
		errors.New(`GET "https://acct.blob.core.windows.net/c?restype=container&sig=` + sasSig + `": 403`),
	} {
		got := Redact(err)
		if strings.Contains(got.Error(), sasSig) || strings.Contains(got.Error(), "sig=") {
			t.Errorf("Redact(%T) = %q, still has the signature", err, got)
		}
		if !strings.Contains(got.Error(), "/acct/exports") && !strings.Contains(got.Error(), "windows.net/c") {
			t.Errorf("Redact(%T) = %q lost the URL's path", err, got)
		}
		if IsPermanent(err) != IsPermanent(got) {
			t.Errorf("Redact(%T) changed whether the error is permanent", err)
		}
	}
	if Redact(nil) != nil {
		t.Fatal("Redact(nil) is not nil")
	}
	plain := errors.New("503 Service Unavailable: SlowDown")
	if !errors.Is(Redact(plain), plain) {
		t.Fatal("Redact changed an error without URLs")
	}
}

// syncBuffer is a log destination safe for concurrent writers.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// TestSASNeverInErrorsOrLogs exports to an Azure target with a SAS token whose endpoint refuses connections: the
// failed request's error repeats the container URL with the token in its query, yet neither the stored error, the
// status API nor the logs show the token.
func TestSASNeverInErrorsOrLogs(t *testing.T) {
	e := newEnv(t, repo.ExportTarget{Name: "az", Type: repo.ExportAzure, Account: "acct", Container: "exports",
		Endpoint:    "http://127.0.0.1:1/acct",
		Credentials: &repo.ExportCredentials{SASToken: ptr("sv=2024-08-04&ss=b&srt=co&sp=rwdl&sig=" + sasSig)}})
	var logs syncBuffer
	e.options.Logger = slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug}))
	e.options.MaxAttempts = 1
	e.put("f.txt", "f")
	s := e.service("node-a", 1)
	s.targets.build = NewTarget // the real Azure client
	e.start(s)
	deadline := time.Now().Add(60 * time.Second)
	for e.count("state = 'failed'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the export did not fail")
		}
		time.Sleep(50 * time.Millisecond)
	}
	st, err := s.Status(context.Background(), e.rp.ID, 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(st.FailedExports) != 1 || !strings.Contains(st.LastError, "127.0.0.1:1") {
		t.Fatalf("status %+v: want the failed request's error", st)
	}
	for what, text := range map[string]string{"stored error": st.LastError, "failed export": st.FailedExports[0].LastError,
		"logs": logs.String()} {
		if strings.Contains(text, sasSig) || strings.Contains(text, "sig=") {
			t.Errorf("the SAS token is in the %s: %s", what, text)
		}
	}
	if !strings.Contains(logs.String(), "export failed") {
		t.Errorf("the failure was not logged: %s", logs.String())
	}
}

func ptr[T any](v T) *T { return &v }

// TestStaleRetryDoesNotOverwrite: an export of v1 fails; v2 is uploaded and being exported when v1 is retried. v2
// is exported and its row deleted, so the retried v1 finds no newer row, but it must not write v1 over v2.
func TestStaleRetryDoesNotOverwrite(t *testing.T) {
	e := newEnv(t, fakeS3("t", true))
	f := e.fakes["t"]
	f.setFail(permanent{errors.New("AccessDenied")})
	e.put("x.txt", "v1")
	s := e.service("node-a", 2)
	stop := e.start(s)
	deadline := time.Now().Add(10 * time.Second)
	for e.count("state = 'failed'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("v1 not failed")
		}
		time.Sleep(10 * time.Millisecond)
	}
	stop()

	// exportWhileRetrying uploads (or deletes) the file and, while that export runs, retries the failed one.
	exportWhileRetrying := func(change func()) {
		t.Helper()
		f.setFail(nil)
		block := make(chan struct{})
		f.mu.Lock()
		f.block = block
		f.mu.Unlock()
		change()
		for e.count("state = 'running'") == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the newer change was not claimed")
			}
			time.Sleep(10 * time.Millisecond)
		}
		if n, err := s.Retry(context.Background(), e.rp.ID, nil); err != nil || n != 1 {
			t.Fatalf("retry of the older change: %d %v", n, err)
		}
		// Run the retried change only once the newer one is exported and its row gone (while the newer row
		// exists the older one is skipped anyway).
		if _, err := e.pool.Exec(context.Background(),
			"UPDATE export_outbox SET run_at = now() + interval '700 milliseconds' WHERE state = 'pending'"); err != nil {
			t.Fatal(err)
		}
		close(block)
		e.waitDrained()
	}
	var v2 string
	// node-b polls slowly, so it does not claim the retried row between the retry and the delay set above.
	e.options.Poll = 300 * time.Millisecond
	e.start(e.service("node-b", 2))
	exportWhileRetrying(func() { v2 = e.put("x.txt", "v2") })
	f.mu.Lock()
	got, puts := f.objects["x.txt"], f.puts["x.txt"]
	f.mu.Unlock()
	if got != v2 || len(puts) != 1 {
		t.Fatalf("the target has %s after puts %v, want only v2 %s", got, puts, v2)
	}

	// Likewise a stale retried delete does not delete a file uploaded again.
	f.setFail(permanent{errors.New("AccessDenied")})
	if err := e.arts.Delete(context.Background(), e.rp.ID, "x.txt"); err != nil {
		t.Fatal(err)
	}
	for e.count("state = 'failed'") == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the delete did not fail")
		}
		time.Sleep(10 * time.Millisecond)
	}
	var v3 string
	exportWhileRetrying(func() { v3 = e.put("x.txt", "v3") })
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.objects["x.txt"] != v3 || f.deletes["x.txt"] != 0 {
		t.Fatalf("after a stale delete was retried the target has %q (%d deletes), want v3 %s", f.objects["x.txt"],
			f.deletes["x.txt"], v3)
	}
}

// tcpProxy forwards connections to upstream until cut, which drops them all and refuses new ones.
type tcpProxy struct {
	ln     net.Listener
	mu     sync.Mutex
	conns  []net.Conn
	closed bool
}

func newTCPProxy(t *testing.T, upstream string) *tcpProxy {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &tcpProxy{ln: ln}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			u, err := net.Dial("tcp", upstream)
			if err != nil {
				_ = c.Close()
				continue
			}
			p.mu.Lock()
			if p.closed { // accepted just before the cut
				p.mu.Unlock()
				_ = c.Close()
				_ = u.Close()
				continue
			}
			p.conns = append(p.conns, c, u)
			p.mu.Unlock()
			go func() { _, _ = io.Copy(u, c); _ = u.Close() }()
			go func() { _, _ = io.Copy(c, u); _ = c.Close() }()
		}
	}()
	t.Cleanup(p.cut)
	return p
}

func (p *tcpProxy) cut() {
	_ = p.ln.Close() // refuses new connections
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// TestHeartbeatStopsWithoutDatabase: a node that cannot reach the database cannot renew its lease, so after a
// whole lease it stops the export: another node may have taken it over by then.
func TestHeartbeatStopsWithoutDatabase(t *testing.T) {
	e := newEnv(t, fakeS3("t", false))
	e.options.Lease = 2 * time.Second // renewals succeed until the cut even on a slow, loaded runner
	f := e.fakes["t"]
	f.block = make(chan struct{}) // never closed: only a cancelled export ends
	e.put("slow.txt", "slow")

	cfg := e.pool.Config()
	proxy := newTCPProxy(t, net.JoinHostPort(cfg.ConnConfig.Host, strconv.Itoa(int(cfg.ConnConfig.Port))))
	pcfg := cfg.Copy()
	host, port, _ := net.SplitHostPort(proxy.ln.Addr().String())
	pcfg.ConnConfig.Host = host
	p, err := strconv.Atoi(port)
	if err != nil {
		t.Fatal(err)
	}
	pcfg.ConnConfig.Port = uint16(p) //nolint:gosec // a port number

	pcfg.ConnConfig.ConnectTimeout = 200 * time.Millisecond
	pool, err := pgxpool.NewWithConfig(context.Background(), pcfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)

	o := e.options
	o.NodeID, o.Workers = "node-cut-off", 1
	s := New(pool, e.repos, e.blobs, o)
	s.targets.build = func(_ context.Context, t repo.ExportTarget, _ repo.ExportSecrets) (Target, error) {
		return e.fakes[t.Name], nil
	}
	lost := testutil.ToFloat64(metrics.Exports.WithLabelValues("lease_lost"))
	e.start(s)
	// Cut only once the export is copying: before that it still reads the database, and a failed read ends it
	// as a retry, not through the lease.
	deadline := time.Now().Add(30 * time.Second)
	for f.blocked.Load() == 0 {
		if time.Now().After(deadline) {
			t.Fatal("the export did not start copying")
		}
		time.Sleep(10 * time.Millisecond)
	}
	proxy.cut()
	cut := time.Now()
	for testutil.ToFloat64(metrics.Exports.WithLabelValues("lease_lost")) == lost {
		if time.Since(cut) > 4*o.Lease {
			t.Fatalf("the export kept running %v after its database went away, with a lease of %v", time.Since(cut), o.Lease)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func TestChunkSize(t *testing.T) {
	const mib = 1 << 20
	for _, c := range []struct {
		size     int64
		maxParts int
		want     int
	}{
		{0, maxS3Parts, partSize},
		{int64(partSize) * maxS3Parts, maxS3Parts, partSize},
		{int64(partSize)*maxS3Parts + 1, maxS3Parts, 9 * mib},
		{5 << 40, maxS3Parts, 525 * mib}, // the largest S3 object
		{int64(partSize) * maxAzureBlocks, maxAzureBlocks, partSize},
	} {
		got := chunkSize(c.size, c.maxParts)
		if got != c.want {
			t.Errorf("chunkSize(%d, %d) = %d, want %d", c.size, c.maxParts, got, c.want)
		}
		if int64(got)*int64(c.maxParts) < c.size || got%mib != 0 {
			t.Errorf("chunkSize(%d, %d) = %d does not cover the content in whole MiB", c.size, c.maxParts, got)
		}
	}
}
