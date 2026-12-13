// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net/url"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// driverErr is an error as the driver wraps a network failure: it says whether anything was sent.
type driverErr struct {
	err  error
	safe bool
}

func (e *driverErr) Error() string     { return "driver: " + e.err.Error() }
func (e *driverErr) Unwrap() error     { return e.err }
func (e *driverErr) SafeToRetry() bool { return e.safe }

func pgErr(code string) error { return &pgconn.PgError{Severity: "ERROR", Code: code} }

// TestFailoverErrors: which errors a failover produces, and which of them may be retried before and at COMMIT.
func TestFailoverErrors(t *testing.T) {
	cases := []struct {
		name                            string
		err                             error
		readOnly, gone, retry, atCommit bool
	}{
		{"read-only transaction", pgErr("25006"), true, false, true, true},
		{"read-only, wrapped", fmt.Errorf("record blob: %w", pgErr("25006")), true, false, true, true},
		{"read-only server found by a check", fmt.Errorf("advisory lock: %w", db.ErrReadOnly), true, false, true, true},
		{"admin shutdown", pgErr("57P01"), false, true, true, false},
		{"crash shutdown", pgErr("57P02"), false, true, true, false},
		{"starting up", pgErr("57P03"), false, true, true, false},
		{"connection failure", pgErr("08006"), false, true, true, false},
		{"connect error", &pgconn.ConnectError{}, false, true, true, false},
		{"lost after sending", &driverErr{err: io.ErrUnexpectedEOF}, false, true, true, false},
		{"reset after sending", &driverErr{err: syscall.ECONNRESET}, false, true, true, false},
		{"connection closed", fmt.Errorf("x: %w", pgconn.ErrConnClosed), false, true, true, false},
		{"nothing sent", &driverErr{err: syscall.EPIPE, safe: true}, false, true, true, true},
		{"unique violation", pgErr("23505"), false, false, false, false},
		{"serialization failure", pgErr("40001"), false, false, false, false},
		{"syntax error", pgErr("42601"), false, false, false, false},
		{"no rows", pgx.ErrNoRows, false, false, false, false},
		{"object store EOF", fmt.Errorf("move blob into place: %w", io.ErrUnexpectedEOF), false, false, false, false},
		{"context canceled", context.Canceled, false, false, false, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := db.ReadOnly(c.err); got != c.readOnly {
				t.Errorf("ReadOnly = %v", got)
			}
			if got := db.ServerGone(c.err); got != c.gone {
				t.Errorf("ServerGone = %v", got)
			}
			if got := db.Retryable(c.err); got != c.retry {
				t.Errorf("retryable = %v", got)
			}
			if got := db.CommitRetryable(c.err); got != c.atCommit {
				t.Errorf("retryable at COMMIT = %v", got)
			}
		})
	}
}

// lazyPool is a pool that never connects: Retry only needs to know it is one.
func lazyPool(t *testing.T) *pgxpool.Pool {
	t.Helper()
	pool, err := pgxpool.New(context.Background(), "postgres://stashyard@192.0.2.1/stashyard")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(pool.Close)
	return pool
}

func TestRetry(t *testing.T) {
	db.FastRetries(t)
	ctx := context.Background()
	pool := lazyPool(t)
	run := func(q db.Conn, errs ...error) (int, error) {
		n := 0
		err := db.Retry(ctx, q, func() error {
			n++
			if n <= len(errs) {
				return errs[n-1]
			}
			return nil
		})
		return n, err
	}
	if n, err := run(pool, pgErr("57P01"), pgErr("25006")); err != nil || n != 3 {
		t.Errorf("after two failover errors: %d attempts, %v", n, err)
	}
	if n, err := run(pool, pgErr("23505")); err == nil || n != 1 {
		t.Errorf("a unique violation is not retried: %d attempts, %v", n, err)
	}
	gone := pgErr("57P01")
	if n, err := run(pool, gone, gone, gone, gone, gone); !errors.Is(err, gone) || n != 4 {
		t.Errorf("retries are bounded: %d attempts, %v", n, err)
	}
	var single *pgx.Conn // a single connection that failed is gone: never retried
	if n, err := run(single, gone); err == nil || n != 1 {
		t.Errorf("on a single connection: %d attempts, %v", n, err)
	}
	cctx, cancel := context.WithCancel(ctx)
	cancel()
	n := 0
	_ = db.Retry(cctx, pool, func() error { n++; return gone })
	if n != 1 {
		t.Errorf("with the context ended: %d attempts", n)
	}
}

// readOnlyConn leaves an idle connection in pool whose session is read-only, as every connection to a primary
// that a failover demoted (or fenced with default_transaction_read_only) is.
func readOnlyConn(t *testing.T, pool *pgxpool.Pool) *pgx.Conn {
	t.Helper()
	ctx := context.Background()
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	raw := c.Conn()
	c.Release()
	return raw
}

// TestReadOnlyErrorDropsConnections: a write refused because the server is read-only closes that connection and
// every idle one of the pool, so the next statements go to a writable server.
func TestReadOnlyErrorDropsConnections(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	var idle []*pgxpool.Conn
	for range 3 {
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		idle = append(idle, c)
	}
	for _, c := range idle {
		c.Release()
	}
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	_, err = c.Exec(ctx, "CREATE TABLE refused (n int)")
	if !db.ReadOnly(err) {
		t.Fatalf("write on a read-only session: %v", err)
	}
	if !c.Conn().IsClosed() {
		t.Error("the connection that found its server read-only is still open")
	}
	c.Release()
	// The pool's other connections, idle, talk to the same server: they are dropped too.
	deadline := time.Now().Add(5 * time.Second)
	for pool.Stat().TotalConns() > 0 {
		if time.Now().After(deadline) {
			t.Fatalf("%d connections to the read-only server are left", pool.Stat().TotalConns())
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := pool.Exec(ctx, "CREATE TABLE accepted (n int)"); err != nil {
		t.Errorf("a new connection: %v", err)
	}
}

// TestTxRetriesWhatNeverCommitted: a transaction refused by a read-only server runs again on a new connection and
// commits once; one whose COMMIT may have been applied (the connection lost at COMMIT) is not run again.
func TestTxRetriesWhatNeverCommitted(t *testing.T) {
	db.FastRetries(t)
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if _, err := pool.Exec(ctx, "CREATE TABLE t (n int)"); err != nil {
		t.Fatal(err)
	}
	count := func() int {
		var n int
		if err := pool.QueryRow(ctx, "SELECT count(*) FROM t").Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}

	attempts := 0
	err := db.Tx(ctx, pool, func(tx pgx.Tx) error {
		attempts++
		if attempts == 1 {
			// The first attempt meets a demoted server.
			if _, err := tx.Exec(ctx, "SET TRANSACTION READ ONLY"); err != nil {
				return err
			}
		}
		_, err := tx.Exec(ctx, "INSERT INTO t VALUES (1)")
		return err
	})
	if err != nil || attempts != 2 || count() != 1 {
		t.Errorf("refused by a read-only server: %v after %d attempts, %d rows", err, attempts, count())
	}

	// The connection dies between the work and its COMMIT: the outcome is unknown to the client, so no retry.
	attempts = 0
	err = db.Tx(ctx, pool, func(tx pgx.Tx) error {
		attempts++
		if _, err := tx.Exec(ctx, "INSERT INTO t VALUES (2)"); err != nil {
			return err
		}
		var pid int
		if err := tx.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
			return err
		}
		if _, err := pool.Exec(ctx, "SELECT pg_terminate_backend($1, 5000)", pid); err != nil {
			return err
		}
		return nil
	})
	if err == nil || attempts != 1 {
		t.Errorf("lost at COMMIT: %v after %d attempts, want an error after 1", err, attempts)
	}

	// An ordinary error is the caller's.
	attempts = 0
	err = db.Tx(ctx, pool, func(tx pgx.Tx) error {
		attempts++
		_, err := tx.Exec(ctx, "INSERT INTO missing VALUES (1)")
		return err
	})
	if err == nil || attempts != 1 {
		t.Errorf("missing table: %v after %d attempts", err, attempts)
	}
}

// TestLocksOnlyOnWritableServer: a lock is never taken on a connection whose server is read-only: a demoted primary
// still grants advisory locks that no node on the new primary sees. The helpers drop that connection and take the
// lock on a new one.
func TestLocksOnlyOnWritableServer(t *testing.T) {
	db.FastRetries(t)
	ctx := context.Background()
	pool := dbtest.Empty(t)
	writable := func(conn *pgxpool.Conn) error {
		if err := db.CheckWritable(ctx, conn); err != nil {
			return fmt.Errorf("fn runs on a read-only server: %w", err)
		}
		return nil
	}
	t.Run("WithLock", func(t *testing.T) {
		stale := readOnlyConn(t, pool)
		if err := db.WithLock(ctx, pool, db.LockKey("t", "with"), writable); err != nil {
			t.Error(err)
		}
		if !stale.IsClosed() {
			t.Error("the read-only connection was kept")
		}
	})
	t.Run("TryLock", func(t *testing.T) {
		stale := readOnlyConn(t, pool)
		ok, err := db.TryLock(ctx, pool, db.LockKey("t", "try"), writable)
		if err != nil || !ok {
			t.Errorf("acquired %v: %v", ok, err)
		}
		if !stale.IsClosed() {
			t.Error("the read-only connection was kept")
		}
	})
	t.Run("WithLockListen", func(t *testing.T) {
		stale := readOnlyConn(t, pool)
		err := db.WithLockListen(ctx, pool, db.LockKey("t", "listen"), "t_channel", func(conn *pgxpool.Conn, _ []string) error {
			return writable(conn)
		})
		if err != nil {
			t.Error(err)
		}
		if !stale.IsClosed() {
			t.Error("the read-only connection was kept")
		}
	})
	// A lock given up on the read-only server is free: a second holder gets it at once.
	key := db.LockKey("t", "released")
	readOnlyConn(t, pool)
	if _, err := db.TryLock(ctx, pool, key, func(*pgxpool.Conn) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ok, err := db.TryLock(ctx, pool, key, func(*pgxpool.Conn) error { return nil })
	if err != nil || !ok {
		t.Errorf("lock after a read-only attempt: %v %v", ok, err)
	}
}

// TestConnectsOnlyToWritableServer: a URL without target_session_attrs still connects only to a writable server,
// so a node pointed at a standby fails at once instead of at its first write.
func TestConnectsOnlyToWritableServer(t *testing.T) {
	ctx := context.Background()
	u := dbtest.URL(t)
	admin, err := pgx.Connect(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	var name string
	if err := admin.QueryRow(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	// New sessions of this database start read-only, as on a standby.
	if _, err := admin.Exec(ctx, "ALTER DATABASE "+pgx.Identifier{name}.Sanitize()+" SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	_ = admin.Close(ctx)
	if pool, err := db.Open(ctx, db.Config{URL: u}); err == nil {
		pool.Close()
		t.Error("connected to a read-only server")
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	if pool, err := db.Open(ctx, db.Config{URL: u + sep + "target_session_attrs=any"}); err != nil {
		t.Errorf("target_session_attrs=any: %v", err)
	} else {
		pool.Close()
	}
}

// TestConnectErrors: a failed connection is retried when no server could be used (refused, only standbys), not
// when a server refused the credentials.
func TestConnectErrors(t *testing.T) {
	ctx := context.Background()
	_, err := pgx.Connect(ctx, "postgres://stashyard@127.0.0.1:1,127.0.0.1:2/stashyard?connect_timeout=5")
	if err == nil || !db.ServerGone(err) || !db.Retryable(err) {
		t.Errorf("both hosts refuse: %v, retryable %v", err, db.Retryable(err))
	}
	u, err := url.Parse(dbtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	u.User = url.UserPassword(u.User.Username(), "wrong-password")
	_, err = pgx.Connect(ctx, u.String())
	if err == nil || db.ServerGone(err) || db.Retryable(err) {
		t.Errorf("wrong password: %v, retryable %v", err, db.Retryable(err))
	}
}
