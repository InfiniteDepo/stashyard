// SPDX-License-Identifier: Apache-2.0

// Package db connects to PostgreSQL, the single source of truth (ADR 0004), and runs schema migrations.
package db

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"net"
	"os"
	"strings"
	"sync/atomic"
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
	// TCPUserTimeout drops a connection whose sent data stays unacknowledged this long (TCP_USER_TIMEOUT, Linux;
	// 0 means the default, DefaultTCPUserTimeout): a request waiting on a server that vanished without closing its
	// connections (a crash, a killed VM) fails after it, and can be retried on the new primary. Lower notices a
	// failover sooner; but any network stall that long (a VM live migration, a load balancer's hiccup) then drops
	// every connection, failing requests (503) and leaving commits in flight unacknowledged.
	TCPUserTimeout time.Duration `yaml:"tcpUserTimeout"`
	// Credential gets the Entra tokens; nil uses azidentity.DefaultAzureCredential. Tests set it.
	Credential azcore.TokenCredential `yaml:"-"`
	// Log receives what the pool does on its own, such as waiting for a writable server in a failover; nil uses
	// slog.Default.
	Log *slog.Logger `yaml:"-"`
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

// This side's timing, shorter: a request waiting on a connection to a server that vanished (killed mid-failover)
// must fail in seconds, so it can be retried on the new primary. Keepalive probes start after clientKeepAliveIdle
// of silence, and a connection whose sent data or probes stay unacknowledged for Config.TCPUserTimeout is dropped
// (Linux). A live server acknowledges both at once, however long its statement runs.
const (
	clientKeepAliveIdle     = 2 * time.Second
	clientKeepAliveInterval = time.Second
	// DefaultTCPUserTimeout is Config.TCPUserTimeout's default.
	DefaultTCPUserTimeout = 15 * time.Second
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
		Enable: true, Idle: clientKeepAliveIdle, Interval: clientKeepAliveInterval, Count: keepAliveCount},
		Control: dialControl(cmp.Or(cfg.TCPUserTimeout, DefaultTCPUserTimeout))}
	pc.ConnConfig.DialFunc = dialer.DialContext
	pc.AfterConnect = func(ctx context.Context, conn *pgx.Conn) error {
		_, err := conn.Exec(ctx, serverKeepAlives)
		return err
	}
	// Failover. Every node writes, so it connects only to a writable server: with several hosts in the URL
	// ("host=db-a.example.org,db-b.example.org" or "postgres://db-a.example.org,db-b.example.org/stashyard") it
	// takes the first that is the primary, and never a standby. A URL that sets target_session_attrs keeps it, as
	// does the PGTARGETSESSIONATTRS environment variable.
	if !strings.Contains(cfg.URL, "target_session_attrs") && os.Getenv("PGTARGETSESSIONATTRS") == "" {
		pc.ConnConfig.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	}
	// When a write is refused because the server turned read-only (demoted by a failover, or fenced while a standby
	// is promoted), the pool's connections are dropped once a writable server takes a connection (DropReadOnly).
	var self atomic.Pointer[pgxpool.Pool]
	pc.ConnConfig.Tracer = readOnlyTracer{pool: &self}

	pool, err := pgxpool.NewWithConfig(ctx, pc)
	if err != nil {
		return nil, fmt.Errorf("connect to database: %w", err)
	}
	self.Store(pool)
	stateOf(pool, cfg.Log)
	pingCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := pool.Ping(pingCtx); err != nil {
		Close(pool)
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
// is free or ctx ends. fn receives the connection, so work that must happen under the lock can use it, and a
// context fenced by the lock: a transaction that Tx (or InTx) runs with it commits only if the lock is still held,
// and otherwise fails with ErrLockLost.
//
// Locks are held only on a writable primary: one granted by a read-only server is given up, and a failover while
// taking one (the connection lost, the server demoted) is retried on a new connection. A failover while fn runs
// ends the lock with the old primary's session, and another node may then take it. Work under the lock must
// therefore run on conn, which fails with the session, or in transactions run by Tx with the fenced context, which
// refuse to commit; statements run on the pool outside them are not protected.
func WithLock(ctx context.Context, pool *pgxpool.Pool, key int64, fn func(ctx context.Context, conn *pgxpool.Conn) error) error {
	conn, _, f, err := lockOn(ctx, pool, key, false)
	if err != nil {
		return err
	}
	defer conn.Release()
	defer unlock(conn, key)
	// Work on the lock's connection that failed because it was lost reports the database unavailable.
	return lostConn(ctx, conn, fn(withFence(ctx, f), conn))
}

// lockOn takes a pool connection and the advisory lock key on it: with try, only if it is free (got reports
// whether it was), else waiting for it. A lock taken on a read-only server (a demoted primary that still accepts
// connections, whose locks no other node sees) is given up and the pool's connections dropped; that, and a lost
// connection, is retried on a new connection, which goes to the writable primary. A lock waited for is checked
// again once taken, as the server may have been fenced during the wait.
func lockOn(ctx context.Context, pool *pgxpool.Pool, key int64, try bool) (conn *pgxpool.Conn, got bool, f fence, err error) {
	// The session's pid and start time identify it for the fence (Tx).
	const session = ", current_setting('transaction_read_only'), pg_backend_pid(), " +
		"(SELECT backend_start FROM pg_stat_activity WHERE pid = pg_backend_pid())"
	q := "SELECT pg_advisory_lock($1) IS NULL" + session
	if try {
		q = "SELECT pg_try_advisory_lock($1)" + session
	}
	err = retry(ctx, "lock", func() (bool, error) {
		c, err := pool.Acquire(ctx)
		if err != nil {
			return retryable(err), err
		}
		var ok bool
		var ro string
		f = fence{}
		if err := c.QueryRow(ctx, q, key).Scan(&ok, &ro, &f.pid, &f.start); err != nil {
			err = lostConn(ctx, c, err)
			c.Release()
			return retryable(err), fmt.Errorf("advisory lock: %w", err)
		}
		if ro == "on" {
			readOnlyConn(pool, c)
			return true, fmt.Errorf("advisory lock: %w", ErrReadOnly)
		}
		if !try {
			// The statement's transaction began before the wait: a server fenced meanwhile (read-only from its next
			// transaction) is found only by a new statement.
			if err := CheckWritable(ctx, c); err != nil {
				err = lostConn(ctx, c, err)
				readOnlyConn(pool, c) // closing the connection frees the lock
				return retryable(err), fmt.Errorf("advisory lock: %w", err)
			}
		}
		conn, got = c, ok || !try
		return false, nil
	})
	return conn, got, f, err
}

// readOnlyConn closes and releases a connection whose server turned out read-only, which also ends any lock it
// holds, and drops the pool's other connections to that server.
func readOnlyConn(pool *pgxpool.Pool, c *pgxpool.Conn) {
	_ = c.Conn().Close(context.Background())
	c.Release()
	DropReadOnly(pool)
}

// WithLockListen is like WithLock, but when another session holds the lock it LISTENs on channel while it waits,
// and passes fn the payloads of the notifications sent there before it got the lock (nil if the lock was free): a
// holder can publish the outcome of its work with pg_notify before unlocking, so waiters learn it (such as a
// failure) without doing the work again. Notifications sent after the lock was acquired are not seen. The
// connection stops listening before fn runs, so it goes back to the pool clean. A failover while waiting starts
// the wait again on the new primary.
func WithLockListen(ctx context.Context, pool *pgxpool.Pool, key int64, channel string, fn func(conn *pgxpool.Conn, notes []string) error) error {
	var (
		conn  *pgxpool.Conn
		notes []string
	)
	err := retry(ctx, "lock", func() (bool, error) {
		c, free, _, err := lockOn(ctx, pool, key, true)
		if err != nil {
			return false, err // lockOn retried already
		}
		if free {
			conn, notes = c, nil
			return false, nil
		}
		n, err := waitListening(ctx, c, key, channel)
		if err != nil {
			if ReadOnly(err) {
				DropReadOnly(pool)
			}
			return retryable(err) && ctx.Err() == nil, err
		}
		conn, notes = c, n
		return false, nil
	})
	if err != nil {
		return err
	}
	defer conn.Release()
	defer unlock(conn, key)
	return lostConn(ctx, conn, fn(conn, notes))
}

// waitListening waits on conn for the advisory lock key, listening on channel meanwhile, and returns the payloads
// that arrived. On an error conn is released.
func waitListening(ctx context.Context, conn *pgxpool.Conn, key int64, channel string) ([]string, error) {
	ident := pgx.Identifier{channel}.Sanitize()
	if _, err := conn.Exec(ctx, "LISTEN "+ident); err != nil {
		err = lostConn(ctx, conn, err)
		conn.Release()
		return nil, err
	}
	var ro string
	lerr := conn.QueryRow(ctx, "SELECT pg_advisory_lock($1) IS NULL, current_setting('transaction_read_only')", key).Scan(nil, &ro)
	if lerr == nil && ro == "on" {
		lerr = ErrReadOnly
	}
	if lerr == nil {
		// The statement's transaction began before the wait: a server fenced meanwhile (read-only from its next
		// transaction) is found only by a new statement.
		lerr = CheckWritable(ctx, conn)
	}
	lerr = lostConn(ctx, conn, lerr) // before the connection is closed below
	// UNLISTEN with a fresh context: a cancelled caller must not leave a listening connection in the pool.
	uctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 5*time.Second)
	_, uerr := conn.Exec(uctx, "UNLISTEN "+ident)
	cancel()
	if uerr != nil || lerr != nil {
		// Drop the connection rather than pool one that may still listen, or hold notifications for its next
		// user (closing it also frees the lock).
		_ = conn.Conn().Close(context.Background())
		conn.Release()
		if lerr != nil {
			return nil, fmt.Errorf("advisory lock: %w", lerr)
		}
		return nil, fmt.Errorf("unlisten: %w", uerr)
	}
	// Drain what arrived while waiting: pgx buffers notifications received with query results, and an
	// already-cancelled context returns them without reading from the connection.
	var notes []string
	done, stop := context.WithCancel(ctx)
	stop()
	for {
		n, err := conn.Conn().WaitForNotification(done)
		if err != nil {
			break
		}
		notes = append(notes, n.Payload)
	}
	return notes, nil
}

// TryLock is like WithLock but returns acquired=false without waiting if another session holds the lock.
func TryLock(ctx context.Context, pool *pgxpool.Pool, key int64, fn func(ctx context.Context, conn *pgxpool.Conn) error) (acquired bool, err error) {
	conn, acquired, f, err := lockOn(ctx, pool, key, true)
	if err != nil {
		return false, err
	}
	defer conn.Release()
	if !acquired {
		return false, nil
	}
	defer unlock(conn, key)
	return true, lostConn(ctx, conn, fn(withFence(ctx, f), conn))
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

// InTx runs fn in a transaction, committing if it returns nil and rolling back otherwise. Like Tx, a transaction
// that a failover interrupted before it committed is run again.
func InTx(ctx context.Context, pool *pgxpool.Pool, fn func(tx pgx.Tx) error) error {
	return Tx(ctx, pool, fn)
}

// Checker reports database reachability to /readyz.
type Checker struct{ Pool *pgxpool.Pool }

// Name implements server.Checker.
func (Checker) Name() string { return "database" }

// Check implements server.Checker.
func (c Checker) Check(ctx context.Context) error { return c.Pool.Ping(ctx) }
