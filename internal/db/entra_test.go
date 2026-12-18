// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/azuretest"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestEntraAuth connects with a password that comes from an Entra token, as Azure Database for PostgreSQL
// expects: the fake authority issues the test server's password as the token, and the URL has no password. The
// test server does not speak TLS, so the connection goes through a TLS-terminating proxy with a test CA, and the
// URL uses sslmode=verify-full as Entra auth requires.
func TestEntraAuth(t *testing.T) {
	u, err := url.Parse(dbtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	addr, caFile := tlsProxy(t, u.Host)
	u.Host = addr
	q := u.Query()
	q.Set("sslmode", "verify-full")
	q.Set("sslrootcert", caFile)
	u.RawQuery = q.Encode()
	auth := azuretest.NewAuthority(t)
	auth.Token = password
	ctx := context.Background()

	pool, err := db.Open(ctx, db.Config{URL: u.String(), EntraAuth: true, Credential: auth.Credential(t)})
	if err != nil {
		t.Fatal(err)
	}
	// Every new connection asks for a token (the credential caches it): open several.
	conns := make([]interface{ Release() }, 0, 3)
	for range 3 {
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Release()
	}
	db.Close(pool)
	if !slices.ContainsFunc(auth.Scopes(), func(s string) bool { return strings.HasPrefix(s, db.EntraScope) }) {
		t.Errorf("token scopes = %v, want %s", auth.Scopes(), db.EntraScope)
	}

	// A token the server does not accept fails the connection.
	auth.Token = "not-the-password"
	if pool, err := db.Open(ctx, db.Config{URL: u.String(), EntraAuth: true, Credential: auth.Credential(t)}); err == nil {
		db.Close(pool)
		t.Error("connected with a wrong token")
	}
}

// TestEntraAuthNeedsVerifiedTLS refuses every sslmode but verify-full before asking for a token or connecting.
func TestEntraAuthNeedsVerifiedTLS(t *testing.T) {
	auth := azuretest.NewAuthority(t)
	ctx := context.Background()
	for _, mode := range []string{"", "disable", "allow", "prefer", "require", "verify-ca"} {
		dsn := "postgres://stashyard-identity@192.0.2.10:5432/stashyard"
		if mode != "" {
			dsn += "?sslmode=" + mode
		}
		pool, err := db.Open(ctx, db.Config{URL: dsn, EntraAuth: true, Credential: auth.Credential(t)})
		if err == nil {
			db.Close(pool)
			t.Errorf("sslmode %q: opened", mode)
		} else if !strings.Contains(err.Error(), "sslmode=verify-full") {
			t.Errorf("sslmode %q: err = %v", mode, err)
		}
	}
	if len(auth.Scopes()) != 0 {
		t.Errorf("asked for a token before refusing: %v", auth.Scopes())
	}
	// Several hosts with verify-full pass the check (each is verified); the host does not answer, so it fails
	// later, at the connection.
	_, err := db.Open(ctx, db.Config{URL: "postgres://stashyard-identity@127.0.0.1:1,127.0.0.1:2/stashyard?sslmode=verify-full",
		EntraAuth: true, Credential: auth.Credential(t)})
	if err == nil || strings.Contains(err.Error(), "sslmode=verify-full") {
		t.Errorf("verify-full: err = %v, want a connection error", err)
	}
	// Without Entra auth any sslmode is the operator's choice.
	if pool, err := db.Open(ctx, db.Config{URL: dbtest.URL(t)}); err != nil {
		t.Errorf("without entraAuth: %v", err)
	} else {
		db.Close(pool)
	}
}

// TestEntraAuthReconnectsAfterReadOnly: a pool signing in with Entra tokens that found its server read-only gets a
// token for its attempts to reach a writable server too, so it reconnects.
func TestEntraAuthReconnectsAfterReadOnly(t *testing.T) {
	plain := dbtest.URL(t)
	u, err := url.Parse(plain)
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	addr, caFile := tlsProxy(t, u.Host)
	u.Host = addr
	q := u.Query()
	q.Set("sslmode", "verify-full")
	q.Set("sslrootcert", caFile)
	u.RawQuery = q.Encode()
	auth := azuretest.NewAuthority(t)
	auth.Token = password
	ctx := context.Background()
	pool, err := db.Open(ctx, db.Config{URL: u.String(), EntraAuth: true, Credential: auth.Credential(t)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(pool) })
	admin, err := pgx.Connect(ctx, plain)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = admin.Close(ctx) }()

	pid := refuseWrite(t, pool)
	deadline := time.Now().Add(5 * time.Second)
	for backendAlive(t, admin, pid) {
		if time.Now().After(deadline) {
			t.Fatal("the pool kept its connection to the read-only server: no attempt to reach a writable one succeeded")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// tlsProxy serves PostgreSQL's TLS negotiation (SSLRequest, then a TLS handshake) with a certificate for
// 127.0.0.1 from a test CA, and passes the decrypted stream to backend. It refuses clients that do not ask for
// TLS. It returns its address and the CA's PEM file.
func tlsProxy(t *testing.T, backend string) (string, string) {
	t.Helper()
	caKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	caTmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "stashyard test CA"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ca, _ := x509.ParseCertificate(caDER)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	leaf := &x509.Certificate{
		SerialNumber: big.NewInt(2), Subject: pkix.Name{CommonName: "127.0.0.1"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IPAddresses: []net.IP{net.IPv4(127, 0, 0, 1)}, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		KeyUsage: x509.KeyUsageDigitalSignature,
	}
	leafDER, err := x509.CreateCertificate(rand.Reader, leaf, ca, &key.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	caFile := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(caFile, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER}), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg := &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{leafDER}, PrivateKey: key}},
		MinVersion:   tls.VersionTLS12,
	}

	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	t.Cleanup(func() { _ = ln.Close(); wg.Wait() })
	sslRequest := binary.BigEndian.AppendUint32(binary.BigEndian.AppendUint32(nil, 8), 80877103)
	wg.Go(func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Go(func() {
				defer func() { _ = c.Close() }()
				_ = c.SetDeadline(time.Now().Add(time.Minute))
				first := make([]byte, 8)
				if _, err := io.ReadFull(c, first); err != nil || !bytes.Equal(first, sslRequest) {
					return // not TLS: no password may follow
				}
				if _, err := c.Write([]byte{'S'}); err != nil {
					return
				}
				tc := tls.Server(c, cfg)
				if err := tc.Handshake(); err != nil {
					return
				}
				b, err := net.Dial("tcp", backend)
				if err != nil {
					return
				}
				defer func() { _ = b.Close() }()
				done := make(chan struct{}, 2)
				go func() { _, _ = io.Copy(b, tc); done <- struct{}{} }()
				go func() { _, _ = io.Copy(tc, b); done <- struct{}{} }()
				<-done
			})
		}
	})
	return ln.Addr().String(), caFile
}
