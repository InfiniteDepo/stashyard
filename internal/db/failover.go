// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"io"
	"net"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"weak"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/prometheus/client_golang/prometheus"
)

// Retries counts database work run again after a failover or a lost connection. The metrics package registers it
// and PoolResets.
var Retries = prometheus.NewCounterVec(prometheus.CounterOpts{
	Namespace: "stashyard", Name: "db_retries_total",
	Help: "Database work run again on a new connection after a failover, a restart or a lost connection, by " +
		"operation (read, tx: a transaction that never committed, lock: taking an advisory lock).",
}, []string{"op"})

// PoolResets counts the times a node dropped all its database connections because their server turned
// read-only.
var PoolResets = prometheus.NewCounterVec(prometheus.CounterOpts{
	Namespace: "stashyard", Name: "db_pool_resets_total",
	Help: "Times this node dropped all its database connections, by reason (read_only: their server was demoted " +
		"to a standby or fenced, so new connections go to the new primary).",
}, []string{"reason"})

// SQLSTATEs a failover or a restart of the database server produces.
const (
	codeReadOnly         = "25006" // read_only_sql_transaction: the server is a standby, or a primary that was demoted
	codeAdminShutdown    = "57P01" // the server is shutting down, or terminated the session
	codeCrashShutdown    = "57P02"
	codeCannotConnectNow = "57P03" // the server is starting up or shutting down
)

// ErrReadOnly is returned when the server a connection talks to accepts no writes: a standby, or a primary that a
// failover demoted or fenced.
var ErrReadOnly = errors.New("the database server is read-only (a standby, or a demoted primary)")

// ReadOnly reports whether err says the database server refused work because it is read-only. Nothing the
// statement or its transaction did was committed.
func ReadOnly(err error) bool {
	if errors.Is(err, ErrReadOnly) {
		return true
	}
	var pgErr *pgconn.PgError
	return errors.As(err, &pgErr) && pgErr.Code == codeReadOnly
}

// ServerGone reports whether err says the connection to the database server was lost, or the server is shutting
// down, restarting or not yet accepting connections: what a failover or a restart looks like from a node.
func ServerGone(err error) bool {
	var connectErr *pgconn.ConnectError
	if errors.As(err, &connectErr) {
		// No server could be used: down, starting, refusing sessions, or only standbys (mid-failover). Not when one
		// refused the credentials or the database: that is configuration, and pgx stops trying other hosts too.
		for _, e := range pgErrors(err) {
			switch e.Code {
			case "28P01", "3D000", "42501": // invalid_password, invalid_catalog_name, insufficient_privilege
				return false
			}
		}
		return true
	}
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) {
		switch pgErr.Code {
		case codeAdminShutdown, codeCrashShutdown, codeCannotConnectNow:
			return true
		}
		return len(pgErr.Code) == 5 && pgErr.Code[:2] == "08" // connection_exception
	}
	// Only errors from the driver: an object store's network error is not a database failover.
	var fromDriver interface{ SafeToRetry() bool }
	if !errors.As(err, &fromDriver) && !errors.Is(err, pgconn.ErrConnClosed) {
		return false
	}
	var netErr net.Error
	return errors.Is(err, pgconn.ErrConnClosed) || errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) ||
		errors.Is(err, net.ErrClosed) || errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE) ||
		errors.Is(err, syscall.ECONNREFUSED) || (errors.As(err, &netErr) && !netErr.Timeout())
}

// pgErrors returns every server error in err's tree: a failed connection to several hosts joins one error per
// host.
func pgErrors(err error) []*pgconn.PgError {
	if err == nil {
		return nil
	}
	if e, ok := err.(*pgconn.PgError); ok { //nolint:errorlint // walking the tree by hand, including joined errors
		return []*pgconn.PgError{e}
	}
	switch u := err.(type) { //nolint:errorlint // walking the tree by hand, including joined errors
	case interface{ Unwrap() []error }:
		var all []*pgconn.PgError
		for _, e := range u.Unwrap() {
			all = append(all, pgErrors(e)...)
		}
		return all
	case interface{ Unwrap() error }:
		return pgErrors(u.Unwrap())
	}
	return nil
}

// retryable reports whether work that failed with err committed nothing and may be run again on another
// connection: the driver sent nothing, the server is read-only, or the server went away before a COMMIT was sent.
func retryable(err error) bool {
	return pgconn.SafeToRetry(err) || ReadOnly(err) || ServerGone(err)
}

// commitRetryable reports whether a COMMIT that failed with err certainly did not commit. A connection lost after
// COMMIT was sent may have committed: that is never retried, the caller gets the error.
func commitRetryable(err error) bool {
	return pgconn.SafeToRetry(err) || ReadOnly(err)
}

// retryDelays are the waits before each retry: a failover's first moments (connections to the old primary
// failing, the pool reconnecting) are absorbed; a longer outage still fails the request, so clients and load
// balancers see it.
var retryDelays = []time.Duration{50 * time.Millisecond, 250 * time.Millisecond, time.Second}

// retry runs attempt until it succeeds, fails for good, or the retries run out. attempt reports whether its error
// may be retried.
func retry(ctx context.Context, op string, attempt func() (bool, error)) error {
	for i := 0; ; i++ {
		again, err := attempt()
		if err == nil || !again || i == len(retryDelays) || ctx.Err() != nil {
			return err
		}
		Retries.WithLabelValues(op).Inc()
		select {
		case <-ctx.Done():
			return err
		case <-time.After(retryDelays[i]):
		}
	}
}

// Retry runs read, which must be idempotent, and runs it again if it failed because the connection was lost or the
// server is read-only or restarting. Only a pool is retried: on a single connection (one holding a lock, a
// transaction) the failure is final.
func Retry(ctx context.Context, q Conn, read func() error) error {
	if _, ok := q.(*pgxpool.Pool); !ok {
		return read()
	}
	return retry(ctx, "read", func() (bool, error) {
		err := read()
		return err != nil && retryable(err), err
	})
}

// ErrLockLost is returned by a transaction run under an advisory lock (with the context WithLock or TryLock gave)
// when the lock's database session has ended, as in a failover, so another node may hold the lock now. The
// transaction was rolled back; the work under the lock must be done again under a new lock, or given up.
var ErrLockLost = errors.New("the advisory lock this work ran under was lost (its database session ended); nothing was committed")

// fence identifies an advisory lock and the session holding it.
type fence struct {
	key   int64
	pid   int32
	start time.Time // the session's backend_start: a pid alone may be reused, on this server or a new primary
}

type fenceKey struct{}

func withFence(ctx context.Context, f fence) context.Context {
	return context.WithValue(ctx, fenceKey{}, f)
}

// checkFence, run as the last statement of a transaction, fails with ErrLockLost unless the session that took the
// lock in ctx still holds it on this server. A transaction that commits after this check while the lock's session
// ends in between can still overlap the next holder's first read: the check narrows the window to the commit
// itself, it does not close it.
func checkFence(ctx context.Context, tx pgx.Tx) error {
	f, ok := ctx.Value(fenceKey{}).(fence)
	if !ok {
		return nil
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_locks l JOIN pg_stat_activity a ON a.pid = l.pid
		WHERE l.locktype = 'advisory' AND l.granted AND l.pid = $1 AND a.backend_start = $2
		AND l.classid = $3 AND l.objid = $4 AND l.objsubid = 1)`,
		f.pid, f.start, uint32(uint64(f.key)>>32), uint32(uint64(f.key))).Scan(&held) //nolint:gosec // G115: the key's halves, as pg_locks shows them
	if err != nil {
		return err
	}
	if !held {
		return ErrLockLost
	}
	return nil
}

// Tx runs fn in a transaction on q, committing if it returns nil and rolling back otherwise. On a pool, a
// transaction that failed before its COMMIT was sent because the connection was lost or the server is read-only
// is run again from the start on another connection, so fn must have no effects outside the transaction that a
// second run would repeat wrongly. A COMMIT that may have been applied is never retried. Under an advisory lock
// (ctx from WithLock or TryLock), the transaction commits only if the lock is still held (ErrLockLost otherwise).
func Tx(ctx context.Context, q Conn, fn func(tx pgx.Tx) error) error {
	if _, ok := ctx.Value(fenceKey{}).(fence); ok {
		work := fn
		fn = func(tx pgx.Tx) error {
			if err := work(tx); err != nil {
				return err
			}
			return checkFence(ctx, tx)
		}
	}
	if _, ok := q.(*pgxpool.Pool); !ok {
		return pgx.BeginFunc(ctx, q, fn)
	}
	return retry(ctx, "tx", func() (bool, error) {
		tx, err := q.Begin(ctx)
		if err != nil {
			return retryable(err), err
		}
		if err := fn(tx); err != nil {
			_ = tx.Rollback(ctx)
			return retryable(err), err
		}
		if err := tx.Commit(ctx); err != nil {
			return commitRetryable(err), err
		}
		return false, nil
	})
}

// CheckWritable returns ErrReadOnly if q's server accepts no writes (a standby, or a primary demoted or fenced
// with default_transaction_read_only).
func CheckWritable(ctx context.Context, q interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}) error {
	var ro string
	if err := q.QueryRow(ctx, "SELECT current_setting('transaction_read_only')").Scan(&ro); err != nil {
		return err
	}
	if ro == "on" {
		return ErrReadOnly
	}
	return nil
}

// lastReset holds, for each pool DropReadOnly reset, when it last did (*atomic.Int64, unix nanoseconds), so a
// burst of read-only errors resets a pool once. It is keyed by a weak pointer, and an entry goes when its pool is
// collected after Close, so the map does not keep closed pools alive (tests open many).
var lastReset sync.Map

// DropReadOnly drops every connection of pool after one of them found its server read-only: a failover demoted the
// server they all talk to. Idle connections close now, those in use when they are released, and new ones are made
// only to a writable server (target_session_attrs=read-write). It is called when a write is refused by a read-only
// server, and by the notification listener and the lock helpers when they find their server read-only.
func DropReadOnly(pool *pgxpool.Pool) {
	key := weak.Make(pool)
	v, loaded := lastReset.LoadOrStore(key, new(atomic.Int64))
	if !loaded {
		runtime.AddCleanup(pool, func(k weak.Pointer[pgxpool.Pool]) { lastReset.Delete(k) }, key)
	}
	last := v.(*atomic.Int64)
	now := time.Now().UnixNano()
	if prev := last.Load(); now-prev < int64(time.Second) || !last.CompareAndSwap(prev, now) {
		return
	}
	PoolResets.WithLabelValues("read_only").Inc()
	pool.Reset()
}

// readOnlyTracer watches statements for writes refused because the server is read-only (SQLSTATE 25006). When
// the server itself is read-only, not just the transaction (BEGIN READ ONLY, SET TRANSACTION READ ONLY), the server
// was demoted or is a standby, and the pool's connections are dropped (DropReadOnly). PostgreSQL 14 and later
// report in_hot_standby and default_transaction_read_only to the client whenever they change; by the end of the
// statement the report of a reload that fenced the server has arrived.
type readOnlyTracer struct{ pool *atomic.Pointer[pgxpool.Pool] }

func (readOnlyTracer) TraceQueryStart(ctx context.Context, _ *pgx.Conn, _ pgx.TraceQueryStartData) context.Context {
	return ctx
}

func (t readOnlyTracer) TraceQueryEnd(_ context.Context, conn *pgx.Conn, data pgx.TraceQueryEndData) {
	if data.Err == nil || !ReadOnly(data.Err) || !serverReadOnly(conn.PgConn()) {
		return
	}
	if p := t.pool.Load(); p != nil {
		DropReadOnly(p)
	}
}

// serverReadOnly reports whether the server conn talks to said it is read-only as a whole.
func serverReadOnly(conn *pgconn.PgConn) bool {
	return conn.ParameterStatus("in_hot_standby") == "on" || conn.ParameterStatus("default_transaction_read_only") == "on"
}
