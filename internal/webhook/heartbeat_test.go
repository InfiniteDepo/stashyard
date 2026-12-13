// SPDX-License-Identifier: Apache-2.0

package webhook

import (
	"context"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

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
			if p.closed {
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
	_ = p.ln.Close()
	p.mu.Lock()
	defer p.mu.Unlock()
	p.closed = true
	for _, c := range p.conns {
		_ = c.Close()
	}
	p.conns = nil
}

// TestHeartbeatStopsWithoutDatabase: a node that cannot reach the database cannot renew its lease, so after a
// whole lease it stops the delivery, whose renewals hang on dead connections: another node may have taken it over.
func TestHeartbeatStopsWithoutDatabase(t *testing.T) {
	e := newEnv(t)
	e.opts.Lease = 2 * time.Second
	e.opts.Timeout = time.Minute // only the lease can end the attempt
	started := make(chan struct{}, 1)
	quit := make(chan struct{})
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		select {
		case started <- struct{}{}:
		default:
		}
		select {
		case <-r.Context().Done():
		case <-quit:
		}
	}))
	t.Cleanup(srv.Close)
	t.Cleanup(func() { close(quit) })
	e.hook(e.rp.ID, srv.URL)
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

	o := e.opts
	o.NodeID, o.Workers = "node-cut-off", 1
	s := New(pool, e.box, o)
	lost := testutil.ToFloat64(metrics.WebhookDeliveries.WithLabelValues("lease_lost"))
	e.start(s)
	select {
	case <-started:
	case <-time.After(30 * time.Second):
		t.Fatal("the delivery did not start")
	}
	proxy.cut()
	cut := time.Now()
	for testutil.ToFloat64(metrics.WebhookDeliveries.WithLabelValues("lease_lost")) == lost {
		if time.Since(cut) > 4*o.Lease {
			t.Fatalf("the delivery kept running %v after its database went away, with a lease of %v", time.Since(cut), o.Lease)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
