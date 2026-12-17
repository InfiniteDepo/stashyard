// SPDX-License-Identifier: Apache-2.0

package remote

import (
	"context"
	"errors"
	"net"
	"net/netip"
	"strings"
	"testing"
	"time"
)

func TestCheckPublicHost(t *testing.T) {
	for _, h := range []string{"127.0.0.1", "::1", "10.1.2.3", "192.168.0.1", "169.254.169.254", "fe80::1", "0.0.0.0", "localhost", "100.64.0.1", "0.1.2.3", "64:ff9b::a00:1",
		"198.18.0.1", "198.19.255.254", "240.0.0.1", "255.255.255.254", "2002:7f00:1::1", "2001:0:4136:e378::1"} {
		if CheckPublicHost(context.Background(), h) == nil {
			t.Errorf("%s accepted", h)
		}
	}
	// Next to the refused ranges, not in them: 2001:4860::/32 is not Teredo's 2001::/32.
	for _, h := range []string{"192.0.2.10", "198.20.0.1", "223.255.255.1", "2001:4860:4860::8888", "2003::1"} {
		if err := CheckPublicHost(context.Background(), h); err != nil {
			t.Errorf("a public address refused: %v", err)
		}
	}
}

// TestGuardedDial: a host CheckPublicHost found public is refused when the address actually dialled is not (a name
// rebound between the check and the connection), every time it is dialled; a host the check did not see (the
// configured upstream, which may be internal) and a request without WithDialCheck connect as before.
func TestGuardedDial(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = ln.Close() }()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			_ = c.Close()
		}
	}()
	_, port, _ := net.SplitHostPort(ln.Addr().String())

	// The check's resolver answers a public address for localhost; the dialer's resolves it to 127.0.0.1.
	defer func(f func(context.Context, string, string) ([]netip.Addr, error)) { lookupNetIP = f }(lookupNetIP)
	lookupNetIP = func(_ context.Context, _, host string) ([]netip.Addr, error) {
		if host == "localhost" || host == "LocalHost" {
			return []netip.Addr{netip.MustParseAddr("192.0.2.10")}, nil
		}
		return nil, errors.New("no such host")
	}
	dial := GuardedDial(&net.Dialer{Timeout: 5 * time.Second})

	ctx := WithDialCheck(context.Background())
	if err := CheckPublicHost(ctx, "LocalHost"); err != nil {
		t.Fatalf("the check refused the public answer: %v", err)
	}
	for range 2 {
		c, err := dial(ctx, "tcp", net.JoinHostPort("localhost", port))
		if err == nil {
			_ = c.Close()
			t.Fatal("dialled localhost, rebound to 127.0.0.1, after the check found it public")
		}
		if !errors.Is(err, ErrUpstream) || !strings.Contains(err.Error(), "not a public address") {
			t.Errorf("refusal = %v", err)
		}
	}
	// WithDialCheck keeps the set it already carries.
	if c, err := dial(WithDialCheck(ctx), "tcp", net.JoinHostPort("localhost", port)); err == nil {
		_ = c.Close()
		t.Error("a nested WithDialCheck lost the checked hosts")
	}

	// Hosts the check did not see, and requests that carry no set, dial as before.
	for _, c := range []struct {
		ctx  context.Context
		addr string
	}{
		{ctx, ln.Addr().String()},
		{WithDialCheck(context.Background()), net.JoinHostPort("localhost", port)},
		{context.Background(), net.JoinHostPort("localhost", port)},
	} {
		conn, err := dial(c.ctx, "tcp", c.addr)
		if err != nil {
			t.Errorf("%s: %v", c.addr, err)
			continue
		}
		_ = conn.Close()
	}
}
