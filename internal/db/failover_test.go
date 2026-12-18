// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus/testutil"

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
		{"unacknowledged (TCP_USER_TIMEOUT)", &driverErr{err: &net.OpError{Op: "write", Err: os.NewSyscallError("write", syscall.ETIMEDOUT)}}, false, true, true, false},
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
	t.Cleanup(func() { db.Close(pool) })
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
	// A write refused only because its transaction is read-only (BEGIN READ ONLY) says nothing about the server:
	// the pool keeps its connections. Checked first, as DropReadOnly acts at most once a second.
	for range 3 {
		if err := pool.Ping(ctx); err != nil {
			t.Fatal(err)
		}
	}
	before := pool.Stat().TotalConns()
	tx, err := pool.BeginTx(ctx, pgx.TxOptions{AccessMode: pgx.ReadOnly})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "CREATE TABLE refused (n int)"); !db.ReadOnly(err) {
		t.Fatalf("write in a read-only transaction: %v", err)
	}
	_ = tx.Rollback(ctx)
	time.Sleep(100 * time.Millisecond) // a reset destroys idle connections at once
	if after := pool.Stat().TotalConns(); after < before {
		t.Errorf("a read-only transaction dropped the pool: %d connections, had %d", after, before)
	}

	// A write refused by a read-only server drops the pool's connections.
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

// readOnlyDatabase makes every new session of u's database read-only, as when no server takes writes (a fenced
// primary, a standby not yet promoted), until the returned function is called. Sessions already open are not
// affected. It also returns an admin session on the database, opened before.
func readOnlyDatabase(t *testing.T, u string) (*pgx.Conn, func()) {
	t.Helper()
	ctx := context.Background()
	admin, err := pgx.Connect(ctx, u)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = admin.Close(context.Background()) })
	var name string
	if err := admin.QueryRow(ctx, "SELECT current_database()").Scan(&name); err != nil {
		t.Fatal(err)
	}
	if _, err := admin.Exec(ctx, "ALTER DATABASE "+name+" SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	writable := func() {
		if _, err := admin.Exec(context.Background(), "ALTER DATABASE "+name+" RESET default_transaction_read_only"); err != nil {
			t.Error(err)
		}
	}
	t.Cleanup(writable)
	return admin, writable
}

// refuseWrite turns one of pool's sessions read-only and has it refuse a write, as a fenced server does, and returns
// that session's backend pid.
func refuseWrite(t *testing.T, pool *pgxpool.Pool) uint32 {
	t.Helper()
	ctx := context.Background()
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Release()
	if _, err := c.Exec(ctx, "SET default_transaction_read_only = on"); err != nil {
		t.Fatal(err)
	}
	if _, err := c.Exec(ctx, "CREATE TABLE refused (n int)"); !db.ReadOnly(err) {
		t.Fatalf("write on a read-only session: %v", err)
	}
	return c.Conn().PgConn().PID()
}

// backendAlive reports whether the session with pid is still connected, as the server sees it.
func backendAlive(t *testing.T, admin *pgx.Conn, pid uint32) bool {
	t.Helper()
	var n int
	if err := admin.QueryRow(context.Background(), "SELECT count(*) FROM pg_stat_activity WHERE pid = $1", int64(pid)).Scan(&n); err != nil {
		t.Fatal(err)
	}
	return n > 0
}

// TestReadOnlyServerKeepsConnectionsForReads: while no server takes writes (a fenced primary, a standby not yet
// promoted), a pool that found its server read-only keeps its connections, and reads keep working on them. Once a
// writable server accepts a connection, they are dropped.
func TestReadOnlyServerKeepsConnectionsForReads(t *testing.T) {
	ctx := context.Background()
	u := dbtest.URL(t)
	pool, err := db.Open(ctx, db.Config{URL: u, MaxConns: 20})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close(pool) })
	admin, writable := readOnlyDatabase(t, u)
	failures := testutil.ToFloat64(db.WritableProbeFailures)

	pid := refuseWrite(t, pool)
	time.Sleep(2 * time.Second)
	if !backendAlive(t, admin, pid) {
		t.Fatal("the pool dropped its connections while no server took writes")
	}
	if got := testutil.ToFloat64(db.WaitingForWritable); got != 1 {
		t.Errorf("waiting for a writable server: gauge %v, want 1", got)
	}
	if testutil.ToFloat64(db.WritableProbeFailures) <= failures {
		t.Error("no failed attempt to reach a writable server counted")
	}
	var one int
	if err := pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
		t.Fatalf("a read while no server takes writes: %v", err)
	}

	// A writable server again: the connections go.
	writable()
	deadline := time.Now().Add(5 * time.Second)
	for backendAlive(t, admin, pid) {
		if time.Now().After(deadline) {
			t.Fatal("the connection to the read-only server is left after a writable one came back")
		}
		time.Sleep(10 * time.Millisecond)
	}
	waitGauge(t, 0)
}

// waitGauge waits for db.WaitingForWritable to read want.
func waitGauge(t *testing.T, want float64) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for testutil.ToFloat64(db.WaitingForWritable) != want {
		if time.Now().After(deadline) {
			t.Fatalf("waiting for a writable server: gauge %v, want %v", testutil.ToFloat64(db.WaitingForWritable), want)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestCloseStopsWaitingForWritable: closing a pool that waits for a writable server ends the wait.
func TestCloseStopsWaitingForWritable(t *testing.T) {
	ctx := context.Background()
	u := dbtest.URL(t)
	pool, err := db.Open(ctx, db.Config{URL: u, MaxConns: 20})
	if err != nil {
		t.Fatal(err)
	}
	readOnlyDatabase(t, u)
	refuseWrite(t, pool)
	waitGauge(t, 1)
	db.Close(pool)
	waitGauge(t, 0)
	// No attempt after the wait ended.
	failures := testutil.ToFloat64(db.WritableProbeFailures)
	time.Sleep(time.Second)
	if got := testutil.ToFloat64(db.WritableProbeFailures); got != failures {
		t.Errorf("%v attempts to reach a writable server after the pool was closed", got-failures)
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
	writable := func(_ context.Context, conn *pgxpool.Conn) error {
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
			return writable(ctx, conn)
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
	if _, err := db.TryLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error { return nil }); err != nil {
		t.Fatal(err)
	}
	ok, err := db.TryLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error { return nil })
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
		db.Close(pool)
		t.Error("connected to a read-only server")
	}
	sep := "?"
	if strings.Contains(u, "?") {
		sep = "&"
	}
	if pool, err := db.Open(ctx, db.Config{URL: u + sep + "target_session_attrs=any"}); err != nil {
		t.Errorf("target_session_attrs=any: %v", err)
	} else {
		db.Close(pool)
	}
	t.Setenv("PGTARGETSESSIONATTRS", "any")
	if pool, err := db.Open(ctx, db.Config{URL: u}); err != nil {
		t.Errorf("PGTARGETSESSIONATTRS=any: %v", err)
	} else {
		db.Close(pool)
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
	if db.Misconfigured(err) {
		t.Errorf("both hosts refuse (down, mid-failover): misconfigured")
	}
	_, err = pgx.Connect(ctx, "postgres://stashyard@db.invalid:5432/stashyard?connect_timeout=5")
	if !db.Unavailable(err) || !db.Misconfigured(err) {
		t.Errorf("a host that does not resolve: %v, unavailable %v, misconfigured %v", err, db.Unavailable(err), db.Misconfigured(err))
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
	if !db.Misconfigured(err) {
		t.Errorf("wrong password: not misconfigured")
	}
}

// TestLockFence: a transaction run under a lock with the context the lock gave commits only while the lock's session
// holds it. When the session ends mid-section (a failover, or here pg_terminate_backend) and another holder takes
// the lock and changes the row, the first holder's write is refused instead of overwriting it: no lost update.
func TestLockFence(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if _, err := pool.Exec(ctx, "CREATE TABLE tags (name text PRIMARY KEY, version text)"); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "INSERT INTO tags VALUES ('latest', '1.0.0')"); err != nil {
		t.Fatal(err)
	}
	set := func(ctx context.Context, v string) error {
		return db.Tx(ctx, pool, func(tx pgx.Tx) error {
			_, err := tx.Exec(ctx, "UPDATE tags SET version = $1 WHERE name = 'latest'", v)
			return err
		})
	}
	get := func() string {
		var v string
		if err := pool.QueryRow(ctx, "SELECT version FROM tags WHERE name = 'latest'").Scan(&v); err != nil {
			t.Fatal(err)
		}
		return v
	}
	key := db.LockKey("t", "fence")
	for _, lock := range []string{"TryLock", "WithLock"} {
		t.Run(lock, func(t *testing.T) {
			run := db.WithLock
			if lock == "TryLock" {
				run = func(ctx context.Context, pool *pgxpool.Pool, key int64, fn func(context.Context, *pgxpool.Conn) error) error {
					ok, err := db.TryLock(ctx, pool, key, fn)
					if err == nil && !ok {
						err = errors.New("lock busy")
					}
					return err
				}
			}
			err := run(ctx, pool, key, func(fctx context.Context, conn *pgxpool.Conn) error {
				// While the lock is held, fenced transactions commit.
				if err := set(fctx, "2.0.0-"+lock); err != nil {
					return fmt.Errorf("while held: %w", err)
				}
				// The lock's session ends; another holder takes the lock and moves the tag.
				var pid int
				if err := conn.QueryRow(fctx, "SELECT pg_backend_pid()").Scan(&pid); err != nil {
					return err
				}
				if _, err := pool.Exec(ctx, "SELECT pg_terminate_backend($1, 5000)", pid); err != nil {
					return err
				}
				ok, err := db.TryLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error {
					return set(ctx, "3.0.0-"+lock)
				})
				if err != nil || !ok {
					return fmt.Errorf("second holder: %v %w", ok, err)
				}
				// The first holder's late write is refused.
				if err := set(fctx, "stale-"+lock); !errors.Is(err, db.ErrLockLost) {
					return fmt.Errorf("write after the lock was lost: %w, want ErrLockLost", err)
				}
				return nil
			})
			if err != nil {
				t.Fatal(err)
			}
			if v := get(); v != "3.0.0-"+lock {
				t.Errorf("tag = %s, want the second holder's 3.0.0-%s", v, lock)
			}
		})
	}
	// Without a lock's context, nothing is fenced.
	if err := set(ctx, "4.0.0"); err != nil || get() != "4.0.0" {
		t.Errorf("unfenced write: %v", err)
	}
}

// TestLostConnectionIsUnavailable: pgx returns a failed read as it is (an unexpected EOF), which alone cannot be told
// from an object store's error. When the connection is closed by it, the error means the database is gone: on a
// lock's connection, in a transaction on a connection, and in one on the pool (which runs it again).
func TestLostConnectionIsUnavailable(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	// lose cuts the connection under q, as a vanished server does, and returns what pgx returns for a failed read.
	lose := func(q interface{ Conn() *pgx.Conn }) error {
		_ = q.Conn().PgConn().Conn().Close()
		_, _ = q.Conn().Exec(ctx, "SELECT 1") // pgx notices, and closes the connection
		return fmt.Errorf("read: %w", io.ErrUnexpectedEOF)
	}
	err := db.WithLock(ctx, pool, db.LockKey("t", "lost"), func(_ context.Context, conn *pgxpool.Conn) error {
		return lose(conn)
	})
	if !db.Unavailable(err) {
		t.Errorf("work on a lost lock connection: %v, want unavailable", err)
	}
	ok, err := db.TryLock(ctx, pool, db.LockKey("t", "lost"), func(_ context.Context, conn *pgxpool.Conn) error {
		return lose(conn)
	})
	if !ok || !db.Unavailable(err) {
		t.Errorf("work on a lost try-lock connection: %v, %v, want unavailable", ok, err)
	}
	c, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	err = db.Tx(ctx, c, func(tx pgx.Tx) error { return lose(tx) })
	c.Release()
	if !db.Unavailable(err) {
		t.Errorf("transaction on a lost connection: %v, want unavailable", err)
	}
	attempts := 0
	err = db.Tx(ctx, pool, func(tx pgx.Tx) error {
		if attempts++; attempts == 1 {
			return lose(tx)
		}
		return nil
	})
	if err != nil || attempts != 2 {
		t.Errorf("transaction on the pool whose connection was lost: %v after %d attempts, want success after 2", err, attempts)
	}
	// An error that closed nothing is the caller's.
	if err := db.Tx(ctx, pool, func(pgx.Tx) error { return io.ErrUnexpectedEOF }); db.Unavailable(err) {
		t.Errorf("an object store's EOF: unavailable")
	}
}
