// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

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

// Tx runs fn in a transaction on q, committing if it returns nil and rolling back otherwise. On a pool, a
// transaction that failed before its COMMIT was sent because the connection was lost or the server is read-only
// is run again from the start on another connection, so fn must have no effects outside the transaction that a
// second run would repeat wrongly. A COMMIT that may have been applied is never retried.
func Tx(ctx context.Context, q Conn, fn func(tx pgx.Tx) error) error {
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

// lastReset holds, for each pool DropReadOnly reset, when it last did (*atomic.Int64, unix nanoseconds): a burst of
// read-only errors resets a pool once.
var lastReset sync.Map

// DropReadOnly drops every connection of pool after one of them found its server read-only: a failover demoted the
// server they all talk to. Idle connections close now, those in use when they are released, and new ones are made
// only to a writable server (target_session_attrs=read-write). The driver calls it on a read-only error, and the
// notification listener and the lock helpers when they find their server read-only.
func DropReadOnly(pool *pgxpool.Pool) {
	v, _ := lastReset.LoadOrStore(pool, new(atomic.Int64))
	last := v.(*atomic.Int64)
	now := time.Now().UnixNano()
	if prev := last.Load(); now-prev < int64(time.Second) || !last.CompareAndSwap(prev, now) {
		return
	}
	PoolResets.WithLabelValues("read_only").Inc()
	pool.Reset()
}

// onPgError returns the driver's error hook for pool: it closes a connection on a fatal error (the driver's
// default) and on a read-only error, which means the server was demoted, and then drops the rest of the pool's
// connections too.
func onPgError(pool *atomic.Pointer[pgxpool.Pool]) pgconn.PgErrorHandler {
	return func(_ *pgconn.PgConn, pgErr *pgconn.PgError) bool {
		if pgErr.Code == codeReadOnly {
			if p := pool.Load(); p != nil {
				DropReadOnly(p)
			}
			return false
		}
		return !strings.EqualFold(pgErr.Severity, "FATAL")
	}
}
