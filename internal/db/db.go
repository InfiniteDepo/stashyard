// SPDX-License-Identifier: Apache-2.0

// Package db connects to PostgreSQL, the single source of truth (ADR 0004), and runs schema migrations.
package db

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"net"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

// Conn is a pool or a single connection: anything that can run queries and start transactions.
type Conn interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
	Begin(ctx context.Context) (pgx.Tx, error)
}

// Config configures the connection pool.
type Config struct {
	// URL is a PostgreSQL connection string, e.g. "postgres://stashyard:secret@db.example.org:5432/stashyard".
	URL string `yaml:"url"`
	// MaxConns caps the pool size. Cold remote fetches hold a connection while they download (ADR 0006).
	MaxConns int32 `yaml:"maxConns"`
	// AutoMigrate runs pending migrations at startup.
	AutoMigrate bool `yaml:"autoMigrate"`
	// EntraAuth signs in to Azure Database for PostgreSQL with a Microsoft Entra token instead of a password: the
	// URL names the Entra user (for a managed identity, the name it was added under) and no password, and each new
	// connection gets a fresh token from the node's Azure identity (workload identity on AKS, a managed identity on
	// a VM).
	EntraAuth bool `yaml:"entraAuth"`
	// Credential gets the Entra tokens; nil uses azidentity.DefaultAzureCredential. Tests set it.
	Credential azcore.TokenCredential `yaml:"-"`
}

// EntraScope is the token scope of Azure Database for PostgreSQL (and the other Azure open-source databases).
const EntraScope = "https://ossrdbms-aad.database.windows.net/.default"

// entraPassword sets each new connection's password to an Entra access token. Tokens are cached by the credential
// and renewed before they expire; a connection stays open after its token expires, since PostgreSQL checks the
// password only when connecting.
func entraPassword(cred azcore.TokenCredential) func(context.Context, *pgx.ConnConfig) error {
	return func(ctx context.Context, cc *pgx.ConnConfig) error {
		tok, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{EntraScope}})
		if err != nil {
			return fmt.Errorf("entra token for the database: %w", err)
		}
		cc.Password = tok.Token
		return nil
	}
}

// Keepalive timing for database connections, on both ends: a silent peer is dropped after about
// keepAliveIdle + keepAliveInterval*keepAliveCount (25 seconds) of silence.
const (
	keepAliveIdle     = 10 * time.Second
	keepAliveInterval = 5 * time.Second
	keepAliveCount    = 3
)

// serverKeepAlives sets the server's side of each connection to the same timing, and drops a connection whose sent
// data stays unacknowledged for 30 seconds (tcp_user_timeout, PostgreSQL 12 and later). On a Unix socket the server
// ignores them.
var serverKeepAlives = fmt.Sprintf("SET tcp_keepalives_idle = %d; SET tcp_keepalives_interval = %d; "+
	"SET tcp_keepalives_count = %d; SET tcp_user_timeout = 30000",
	int(keepAliveIdle.Seconds()), int(keepAliveInterval.Seconds()), keepAliveCount)

// Open creates a connection pool and checks the database is reachable.
func Open(ctx context.Context, cfg Config) (*pgxpool.Pool, error) {
	if cfg.URL == "" {
		return nil, errors.New("database url is required")
	}
	pc, err := pgxpool.ParseConfig(cfg.URL)
	if err != nil {
		return nil, fmt.Errorf("parse database url: %w", err)
	}
	if cfg.MaxConns > 0 {
		pc.MaxConns = cfg.MaxConns
	}
	if cfg.EntraAuth {
		if err := verifiedTLS(&pc.ConnConfig.Config); err != nil {
			return nil, err
		}
		cred := cfg.Credential
		if cred == nil {
			if cred, err = azidentity.NewDefaultAzureCredential(nil); err != nil {
				return nil, fmt.Errorf("azure identity for the database: %w", err)
			}
		}
		pc.BeforeConnect = entraPassword(cred)
	}
	pc.MaxConnIdleTime = 5 * time.Minute
	pc.HealthCheckPeriod = 15 * time.Second
	// A peer that vanishes without closing its connections (a crashed host, a network partition) must be noticed in
	// seconds, not after the kernels' default two hours. This side: keepalives on our sockets. The server side
	// matters more: a session advisory lock (WithLock) held by a node that disappeared lasts until the server drops
	// that node's connection, and every other node waits on it meanwhile. The server's keepalives and its limit on
	// unacknowledged data are session settings, set on every new connection.
	dialer := &net.Dialer{Timeout: 10 * time.Second, KeepAliveConfig: net.KeepAliveConfig{
		Enable: true, Idle: keepAliveIdle, Interval: keepAliveInterval, Count: keepAliveCount}}
	pc.ConnConfig.DialFunc = dialer.DialContext
	pc.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, serverKeepAlives)
		return err
	}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		pool.Close()
		return nil, fmt.Errorf("ping database: %w", err)
	}
	return pool, nil
}

// verifiedTLS checks that every way pgx may connect uses TLS with the server's certificate and name verified, as
// sslmode=verify-full does. With Entra auth the password is a token valid for about an hour: sslmode prefer
// falls back to plain text, and require and verify-ca accept a server that is not the one named, so anyone able to
// intercept the connection could take the token.
func verifiedTLS(cc *pgconn.Config) error {
	ok := func(tc *tls.Config) bool { return tc != nil && !tc.InsecureSkipVerify }
	good := ok(cc.TLSConfig)
	for _, fb := range cc.Fallbacks {
		good = good && ok(fb.TLSConfig)
	}
	if !good {
		return errors.New("database.entraAuth sends an access token as the password, so database.url must use " +
			"sslmode=verify-full (certificate and host name verified, no plain-text fallback)")
	}
	return nil
}

// LockKey derives a 64-bit advisory lock key from its parts. Collisions only cause extra waiting, never
// incorrect results (ADR 0006).
func LockKey(parts ...string) int64 {
	h := fnv.New64a()
	for _, p := range parts {
		_, _ = h.Write([]byte(p))
		_, _ = h.Write([]byte{0})
	}
	return int64(h.Sum64()) //nolint:gosec // G115: wrapping into the signed key space is intended.
}

// WithLock holds a session-level advisory lock on a dedicated connection while fn runs. It blocks until the lock
// is free or ctx ends. fn receives the connection, so work that must happen under the lock can use it.
func WithLock(ctx context.Context, pool *pgxpool.Pool, key int64, fn func(conn *pgxpool.Conn) error) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", key); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	defer unlock(conn, key)
	return fn(conn)
}

// WithLockListen is like WithLock, but when another session holds the lock it LISTENs on channel while it waits,
// and passes fn the payloads of the notifications sent there before it got the lock (nil if the lock was free): a
// holder can publish the outcome of its work with pg_notify before unlocking, so waiters learn it (such as a
// failure) without doing the work again. Notifications sent after the lock was acquired are not seen. The
// connection stops listening before fn runs, so it goes back to the pool clean.
func WithLockListen(ctx context.Context, pool *pgxpool.Pool, key int64, channel string, fn func(conn *pgxpool.Conn, notes []string) error) error {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return err
	}
	defer conn.Release()
	var free bool
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&free); err != nil {
		return fmt.Errorf("advisory lock: %w", err)
	}
	var notes []string
	if !free {
		ident := pgx.Identifier{channel}.Sanitize()
		if _, err := conn.Exec(ctx, "LISTEN "+ident); err != nil {
			return err
		}
		_, lerr := conn.Exec(ctx, "SELECT pg_advisory_lock($1)", key)
		// UNLISTEN with a fresh context: a cancelled caller must not leave a listening connection in the pool.
		uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
		_, uerr := conn.Exec(uctx, "UNLISTEN "+ident)
		cancel()
		if uerr != nil {
			// Drop the connection rather than pool one that may still listen (closing it also frees the lock).
			_ = conn.Conn().Close(context.Background())
			if lerr == nil {
				return fmt.Errorf("unlisten: %w", uerr)
			}
		}
		if lerr != nil {
			// Notifications may be buffered on the connection: drop it rather than hand them to its next user.
			_ = conn.Conn().Close(context.Background())
			return fmt.Errorf("advisory lock: %w", lerr)
		}
		// Drain what arrived while waiting: pgx buffers notifications received with query results, and an
		// already-cancelled context returns them without reading from the connection.
		done, stop := context.WithCancel(ctx)
		stop()
		for {
			n, err := conn.Conn().WaitForNotification(done)
			if err != nil {
				break
			}
			notes = append(notes, n.Payload)
		}
	}
	defer unlock(conn, key)
	return fn(conn, notes)
}

// TryLock is like WithLock but returns acquired=false without waiting if another session holds the lock.
func TryLock(ctx context.Context, pool *pgxpool.Pool, key int64, fn func(conn *pgxpool.Conn) error) (acquired bool, err error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	if err := conn.QueryRow(ctx, "SELECT pg_try_advisory_lock($1)", key).Scan(&acquired); err != nil {
		return false, fmt.Errorf("advisory lock: %w", err)
	}
	if !acquired {
		return false, nil
	}
	defer unlock(conn, key)
	return true, fn(conn)
}

func unlock(conn *pgxpool.Conn, key int64) {
	// Use a fresh context: the caller's may be cancelled, and a lock left held would block other nodes until
	// this connection closes. If unlocking fails, drop the connection so the server releases the lock.
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := conn.Exec(ctx, "SELECT pg_advisory_unlock($1)", key); err != nil {
		_ = conn.Conn().Close(ctx)
	}
}

// InTx runs fn in a transaction, committing if it returns nil and rolling back otherwise.
func InTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	return pgx.BeginFunc(ctx, pool, fn)
}

// Checker reports database reachability to /readyz.
type Checker struct{ Pool *pgxpool.Pool }

// Name implements server.Checker.
func (Checker) Name() string { return "database" }

// Check implements server.Checker.
func (c Checker) Check(ctx context.Context) error { return c.Pool.Ping(ctx) }
