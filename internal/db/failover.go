// SPDX-License-Identifier: Apache-2.0

package db

import (
	"cmp"
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"log/slog"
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

	"github.com/infinitedepo/stashyard/internal/servertiming"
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
	var lost *connLostError
	if errors.As(err, &lost) {
		return true
	}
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
		errors.Is(err, syscall.ECONNREFUSED) || errors.Is(err, syscall.ETIMEDOUT) || errors.Is(err, syscall.EHOSTUNREACH) ||
		(errors.As(err, &netErr) && !netErr.Timeout())
}

// Misconfigured reports whether err is a failure to connect that configuration causes rather than a failover:
// every server tried refused the client (pg_hba.conf, the password, the database, the role's rights), or could not
// be resolved, or presented a certificate that does not verify. It is still a 503 (the configuration may be
// changing, the DNS catching up), but worth an error in the log. A failover's refusals are mixed with other errors
// (a standby, a refused connection) and are not counted.
func Misconfigured(err error) bool {
	var connectErr *pgconn.ConnectError
	if !errors.As(err, &connectErr) {
		return false
	}
	hosts := []error{connectErr.Unwrap()}
	if j, ok := hosts[0].(interface{ Unwrap() []error }); ok { //nolint:errorlint // one error per host, joined
		hosts = j.Unwrap()
	}
	for _, h := range hosts {
		if !hostMisconfigured(h) {
			return false
		}
	}
	return len(hosts) > 0
}

func hostMisconfigured(err error) bool {
	for _, e := range pgErrors(err) {
		switch e.Code {
		case "28000", "28P01", "3D000", "42501": // rejected by pg_hba.conf, password, database, rights
			return true
		}
	}
	var dnsErr *net.DNSError
	var certErr *tls.CertificateVerificationError
	var unknownCA x509.UnknownAuthorityError
	var hostname x509.HostnameError
	return (errors.As(err, &dnsErr) && dnsErr.IsNotFound) || errors.As(err, &certErr) ||
		errors.As(err, &unknownCA) || errors.As(err, &hostname)
}

// connLostError marks an error after which the connection it came from was closed, not by the caller's context:
// the server or the network failed. pgx returns a failed read as it is (io.ErrUnexpectedEOF, a reset), which an
// object store's error can look like; the closed connection tells them apart.
type connLostError struct{ err error }

func (e *connLostError) Error() string { return e.err.Error() }
func (e *connLostError) Unwrap() error { return e.err }

// lostConn returns err marked as connLostError if q's connection was closed while producing it, and err otherwise.
func lostConn(ctx context.Context, q any, err error) error {
	var conn *pgx.Conn
	switch c := q.(type) {
	case interface{ Conn() *pgx.Conn }: // *pgxpool.Conn, pgx.Tx
		conn = c.Conn()
	case *pgx.Conn:
		conn = c
	}
	if err == nil || conn == nil || !conn.IsClosed() || ctx.Err() != nil ||
		errors.Is(err, context.Canceled) || errors.Is(err, context.DeadlineExceeded) {
		return err
	}
	var lost *connLostError
	if errors.As(err, &lost) {
		return err
	}
	return &connLostError{err}
}

// Unavailable reports whether err means the database cannot serve the request for now: no server or only a
// read-only one is reachable, the connection was lost, or the advisory lock the work ran under was lost with its
// session (a failover, a restart). The request may be retried; HTTP answers 503.
func Unavailable(err error) bool {
	return err != nil && (errors.Is(err, ErrLockLost) || ReadOnly(err) || ServerGone(err))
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

// fence identifies the database session holding an advisory lock. A session keeps a session-level advisory lock
// until it releases it (after the work under it) or ends, so the session still living means the lock is held.
type fence struct {
	pid   int32
	start time.Time // the session's backend_start: a pid alone may be reused, on this server or a new primary
}

type fenceKey struct{}

// withFence returns ctx carrying f. Like any context value, the fence survives context.WithoutCancel: work detached
// from a request under a lock (the rpm metadata build, cleanup's final record) stays fenced, which is right while it
// runs before the lock is released. Nothing started under a lock may outlive it with this context: its
// transactions would fail with ErrLockLost once the session ends, or pass the check after the release while the
// session lives on in the pool. No caller does; a goroutine that must is to start from a context without the
// lock's (context.Background, or a context that is not derived from fn's).
func withFence(ctx context.Context, f fence) context.Context {
	return context.WithValue(ctx, fenceKey{}, f)
}

// checkFence, run as the last statement of a transaction, fails with ErrLockLost unless the session that took the
// lock in ctx still lives on this server (pg_stat_get_activity, with the same backend_start: a pid alone may be
// reused, on this server or a new primary). A transaction that commits after this check while the lock's session
// ends in between can still overlap the next holder's first read: the check narrows the window to the commit
// itself, it does not close it.
func checkFence(ctx context.Context, tx pgx.Tx) error {
	f, ok := ctx.Value(fenceKey{}).(fence)
	if !ok {
		return nil
	}
	var held bool
	err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM pg_stat_get_activity($1) WHERE backend_start = $2)`,
		f.pid, f.start).Scan(&held)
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
		return lostConn(ctx, q, pgx.BeginFunc(ctx, q, fn))
	}
	return retry(ctx, "tx", func() (bool, error) {
		end := servertiming.Start(ctx, "db-begin") // a pool connection, and BEGIN
		tx, err := q.Begin(ctx)
		end()
		if err != nil {
			return retryable(err), err
		}
		end = servertiming.Start(ctx, "db-work")
		err = fn(tx)
		end()
		if err != nil {
			err = lostConn(ctx, tx, err)
			_ = tx.Rollback(ctx)
			return retryable(err), err
		}
		end = servertiming.Start(ctx, "db-commit")
		err = tx.Commit(ctx)
		end()
		if err != nil {
			err = lostConn(ctx, tx, err)
			return commitRetryable(err), err // a COMMIT lost on the way may have committed: never retried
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

// WaitingForWritable is 1 while this node's pool has found its database server read-only and waits for a writable
// one before dropping its connections (DropReadOnly), and 0 otherwise. WritableProbeFailures counts the attempts to
// reach a writable server that failed meanwhile. The metrics package registers both.
var (
	WaitingForWritable = prometheus.NewGauge(prometheus.GaugeOpts{
		Namespace: "stashyard", Name: "db_waiting_for_writable",
		Help: "1 while the node's database server is read-only and the node waits for a writable server before " +
			"reconnecting (a failover between the fence and the promotion); reads continue on its open connections.",
	})
	WritableProbeFailures = prometheus.NewCounter(prometheus.CounterOpts{
		Namespace: "stashyard", Name: "db_writable_probe_failures_total",
		Help: "Attempts to reach a writable database server that failed while waiting for one (no server takes " +
			"writes yet, or none answered).",
	})
)

// pools holds a *poolState for each pool Open made or DropReadOnly was called for. It is keyed by a weak pointer,
// and an entry goes when its pool is collected, so the map does not keep closed pools alive (tests open many).
var pools sync.Map

type poolState struct {
	log       *slog.Logger
	done      chan struct{} // closed by Close
	closeOnce sync.Once
	waiting   atomic.Bool  // a goroutine is waiting for a writable server
	lastReset atomic.Int64 // unix nanoseconds, so a burst of read-only errors resets the pool once
}

// stateOf returns pool's state, made with log (nil: slog.Default) if it has none yet.
func stateOf(pool *pgxpool.Pool, log *slog.Logger) *poolState {
	key := weak.Make(pool)
	if v, ok := pools.Load(key); ok {
		return v.(*poolState)
	}
	v, loaded := pools.LoadOrStore(key, &poolState{log: cmp.Or(log, slog.Default()), done: make(chan struct{})})
	if !loaded {
		runtime.AddCleanup(pool, func(k weak.Pointer[pgxpool.Pool]) { pools.Delete(k) }, key)
	}
	return v.(*poolState)
}

// Close closes a pool Open made, and stops its wait for a writable server if one is running. Use it instead of
// pool.Close.
func Close(pool *pgxpool.Pool) {
	st := stateOf(pool, nil)
	st.closeOnce.Do(func() { close(st.done) })
	pool.Close()
}

// Waiting for a writable server: the waits between attempts, and the time one attempt may take per host (a host
// that drops packets answers nothing).
var (
	writableWaits   = []time.Duration{100 * time.Millisecond, 250 * time.Millisecond, 500 * time.Millisecond}
	writableTimeout = 2 * time.Second
)

// DropReadOnly drops every connection of pool after one of them found its server read-only (a failover demoted or
// fenced the server they all talk to), once a writable server accepts a connection: idle connections close then,
// those in use when they are released, and new ones are made only to a writable server
// (target_session_attrs=read-write). Until then the connections stay, and reads keep working on them while no
// server takes writes (a fenced primary refuses new sessions, the standby is not yet promoted). A writable server
// is tried every half second, each try taking at most 2 seconds per host, so reads may go to the old primary for
// that long after the promotion. It is called when a write is refused by a read-only server, and by the
// notification listener and the lock helpers when they find their server read-only.
func DropReadOnly(pool *pgxpool.Pool) {
	st := stateOf(pool, nil)
	select {
	case <-st.done:
		return // closed: a statement refused while it closed starts no wait
	default:
	}
	if time.Now().UnixNano()-st.lastReset.Load() < int64(time.Second) || !st.waiting.CompareAndSwap(false, true) {
		return
	}
	pc := pool.Config()
	// The probe connects as the pool does (BeforeConnect sets an Entra token as the password), but always only to
	// a writable server, without the pool's tracer (which refers to the pool, and would keep it alive), and gives
	// up on a silent host sooner.
	probe := pc.ConnConfig
	probe.Tracer = nil
	probe.ValidateConnect = pgconn.ValidateConnectTargetSessionAttrsReadWrite
	probe.ConnectTimeout = writableTimeout
	before := pc.BeforeConnect
	key := weak.Make(pool)
	WaitingForWritable.Inc()
	st.log.Warn("the database server is read-only; reads continue on the open connections, and the node " +
		"reconnects once a writable server accepts a connection")
	go func() {
		defer st.waiting.Store(false)
		defer WaitingForWritable.Dec()
		began := time.Now()
		for i := 0; ; i++ {
			err := writableServer(st.done, probe, before)
			if err == nil {
				p := key.Value()
				if p == nil {
					return
				}
				st.lastReset.Store(time.Now().UnixNano())
				PoolResets.WithLabelValues("read_only").Inc()
				p.Reset()
				st.log.Info("a writable database server accepted a connection; reconnecting",
					"waited", time.Since(began).Round(time.Millisecond), "attempts", i+1)
				return
			}
			WritableProbeFailures.Inc()
			select {
			case <-st.done:
				st.log.Info("stopped waiting for a writable database server: the pool was closed",
					"waited", time.Since(began).Round(time.Millisecond), "last_error", err)
				return
			case <-time.After(writableWaits[min(i, len(writableWaits)-1)]):
			}
			if key.Value() == nil {
				return // the pool was collected without Close
			}
		}
	}()
}

// writableServer connects with cfg, after before (the pool's BeforeConnect) if set, and returns nil if the server
// takes writes. It gives up when done is closed.
func writableServer(done <-chan struct{}, cfg *pgx.ConnConfig, before func(context.Context, *pgx.ConnConfig) error) error {
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(len(cfg.Fallbacks)+2)*writableTimeout)
	defer cancel()
	go func() {
		select {
		case <-done:
			cancel()
		case <-ctx.Done():
		}
	}()
	cc := cfg.Copy()
	if before != nil {
		if err := before(ctx, cc); err != nil {
			return err
		}
	}
	conn, err := pgx.ConnectConfig(ctx, cc)
	if err != nil {
		return err
	}
	defer func() { _ = conn.Close(context.Background()) }()
	if serverReadOnly(conn.PgConn()) {
		return ErrReadOnly
	}
	return CheckWritable(ctx, conn)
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
