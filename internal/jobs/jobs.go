// SPDX-License-Identifier: Apache-2.0

// Package jobs is the cluster-wide background job queue (ADR 0006). Jobs live in PostgreSQL, are claimed with
// FOR UPDATE SKIP LOCKED and held with a lease that the worker extends while running. A node that dies loses its
// leases, and its jobs are claimed again by another node. Handlers must therefore be idempotent.
package jobs

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// Job is a claimed job passed to its handler.
type Job struct {
	ID       int64
	Kind     string
	Payload  json.RawMessage
	Attempts int
}

// Handler runs one job. Returning an error retries the job with backoff until it has used its attempts.
// Wrap the error with Permanent to fail the job at once.
type Handler func(ctx context.Context, job Job) error

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

// Permanent marks err as not worth retrying.
func Permanent(err error) error { return permanentError{err} }

// IsPermanent reports whether err was marked with Permanent.
func IsPermanent(err error) bool {
	var p permanentError
	return errors.As(err, &p)
}

// Querier is a pool or a transaction.
type Querier interface {
	Exec(ctx context.Context, sql string, args ...any) (pgconn.CommandTag, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// EnqueueOptions configures Enqueue.
type EnqueueOptions struct {
	// UniqueKey, if set, prevents a second queued or running job with the same key.
	UniqueKey string
	// RunAt delays the job. Zero means now.
	RunAt time.Time
	// MaxAttempts defaults to 5.
	MaxAttempts int
}

// Enqueue adds a job. Pass a transaction to enqueue atomically with other changes. enqueued is false if a job with
// the same unique key is already queued or running.
func Enqueue(ctx context.Context, q Querier, kind string, payload any, opts EnqueueOptions) (id int64, enqueued bool, err error) {
	body, err := json.Marshal(payload)
	if err != nil {
		return 0, false, fmt.Errorf("encode job payload: %w", err)
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 5
	}
	var uniq *string
	if opts.UniqueKey != "" {
		uniq = &opts.UniqueKey
	}
	var runAt *time.Time
	if !opts.RunAt.IsZero() {
		runAt = &opts.RunAt
	}
	err = q.QueryRow(ctx, `
		INSERT INTO jobs (kind, payload, unique_key, run_at, max_attempts)
		VALUES ($1, $2, $3, coalesce($4, now()), $5)
		ON CONFLICT (unique_key) WHERE unique_key IS NOT NULL AND state IN ('queued', 'running') DO NOTHING
		RETURNING id`, kind, body, uniq, runAt, opts.MaxAttempts).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return 0, false, nil
	}
	if err != nil {
		return 0, false, fmt.Errorf("enqueue %s: %w", kind, err)
	}
	return id, true, nil
}

// Options configures a Queue.
type Options struct {
	// NodeID identifies this node in locked_by. It should be unique per process.
	NodeID string
	// Workers is the number of jobs run at once on this node.
	Workers int
	// Lease is how long a claim lasts without a heartbeat.
	Lease time.Duration
	// Poll is how often idle workers look for work.
	Poll time.Duration
	// ShutdownGrace is how long running jobs may continue after Run's context ends before they are cancelled
	// and released back to the queue.
	ShutdownGrace time.Duration
	Logger        *slog.Logger
}

// Queue runs registered handlers for queued jobs.
type Queue struct {
	pool     *pgxpool.Pool
	opts     Options
	mu       sync.RWMutex
	handlers map[string]Handler
	wake     chan struct{}
}

// New returns a Queue. Register handlers before calling Run.
func New(pool *pgxpool.Pool, opts Options) *Queue {
	if opts.Workers <= 0 {
		opts.Workers = 4
	}
	if opts.Lease <= 0 {
		opts.Lease = time.Minute
	}
	if opts.Poll <= 0 {
		opts.Poll = time.Second
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 20 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Queue{pool: pool, opts: opts, handlers: map[string]Handler{}, wake: make(chan struct{}, 1)}
}

// Register sets the handler for a job kind. Nodes only claim kinds they have handlers for, so during a rolling
// upgrade older nodes leave newer kinds to newer nodes.
func (q *Queue) Register(kind string, h Handler) {
	q.mu.Lock()
	defer q.mu.Unlock()
	q.handlers[kind] = h
}

// Kick wakes idle workers, e.g. right after enqueueing on this node.
func (q *Queue) Kick() {
	select {
	case q.wake <- struct{}{}:
	default:
	}
}

func (q *Queue) kinds() []string {
	q.mu.RLock()
	defer q.mu.RUnlock()
	out := make([]string, 0, len(q.handlers))
	for k := range q.handlers {
		out = append(out, k)
	}
	return out
}

// Run processes jobs until ctx ends, then lets running jobs finish for up to ShutdownGrace before cancelling them
// and releasing their claims.
func (q *Queue) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range q.opts.Workers {
		wg.Go(func() { q.worker(ctx) })
	}
	wg.Wait()
}

func (q *Queue) worker(ctx context.Context) {
	for ctx.Err() == nil {
		job, maxAttempts, ok, err := q.claim(ctx)
		if err != nil && ctx.Err() == nil {
			q.opts.Logger.Warn("claim job", "err", err)
		}
		if !ok {
			select {
			case <-ctx.Done():
			case <-q.wake:
			case <-time.After(q.opts.Poll):
			}
			continue
		}
		q.run(ctx, job, maxAttempts)
	}
}

func (q *Queue) claim(ctx context.Context) (Job, int, bool, error) {
	var (
		j           Job
		maxAttempts int
	)
	err := q.pool.QueryRow(ctx, `
		UPDATE jobs SET state = 'running', attempts = attempts + 1, locked_by = $1,
			locked_until = now() + make_interval(secs => $2)
		WHERE id = (
			SELECT id FROM jobs
			WHERE kind = ANY($3)
			  AND ((state = 'queued' AND run_at <= now()) OR (state = 'running' AND locked_until < now()))
			ORDER BY run_at
			LIMIT 1
			FOR UPDATE SKIP LOCKED)
		RETURNING id, kind, payload, attempts, max_attempts`,
		q.opts.NodeID, q.opts.Lease.Seconds(), q.kinds()).Scan(&j.ID, &j.Kind, &j.Payload, &j.Attempts, &maxAttempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return Job{}, 0, false, nil
	}
	if err != nil {
		return Job{}, 0, false, err
	}
	return j, maxAttempts, true, nil
}

func (q *Queue) run(ctx context.Context, j Job, maxAttempts int) {
	log := q.opts.Logger.With("job", j.ID, "kind", j.Kind, "attempt", j.Attempts)
	// A job re-claimed after a crash may already have used its attempts.
	if j.Attempts > maxAttempts {
		q.finish(j, "failed", errors.New("lease expired after the last attempt"), log)
		return
	}

	// The job's context outlives ctx by ShutdownGrace, and ends early if the lease is lost.
	jobCtx, cancelJob := context.WithCancelCause(context.WithoutCancel(ctx))
	defer cancelJob(nil)
	stopGrace := context.AfterFunc(ctx, func() {
		t := time.NewTimer(q.opts.ShutdownGrace)
		select {
		case <-t.C:
			cancelJob(errShutdown)
		case <-jobCtx.Done():
			t.Stop()
		}
	})
	defer stopGrace()

	hbDone := make(chan struct{})
	go q.heartbeat(jobCtx, j, cancelJob, hbDone)

	q.mu.RLock()
	h := q.handlers[j.Kind]
	q.mu.RUnlock()
	start := time.Now()
	err := safeRun(jobCtx, h, j)
	cancelJob(nil)
	<-hbDone
	metrics.JobDuration.WithLabelValues(j.Kind).Observe(time.Since(start).Seconds())

	var result string
	switch {
	case errors.Is(context.Cause(jobCtx), errLeaseLost):
		result = "lease_lost"
		log.Warn("job lease lost; another node may run it")
	case err == nil:
		result = "succeeded"
		log.Info("job succeeded", "duration", time.Since(start).String())
		q.finish(j, "succeeded", nil, log)
	case errors.Is(context.Cause(jobCtx), errShutdown):
		result = "released"
		log.Info("job interrupted by shutdown; releasing")
		q.release(j, log)
	default:
		if IsPermanent(err) || j.Attempts >= maxAttempts {
			result = "failed"
			log.Error("job failed", "err", err)
			q.finish(j, "failed", err, log)
		} else {
			result = "retry"
			log.Warn("job failed; will retry", "err", err)
			q.retry(j, err, log)
		}
	}
	metrics.JobRuns.WithLabelValues(j.Kind, result).Inc()
}

var (
	errLeaseLost = errors.New("job lease lost")
	errShutdown  = errors.New("node shutting down")
)

func safeRun(ctx context.Context, h Handler, j Job) (err error) {
	defer func() {
		if r := recover(); r != nil {
			err = fmt.Errorf("panic: %v", r)
		}
	}()
	return h(ctx, j)
}

func (q *Queue) heartbeat(ctx context.Context, j Job, cancel context.CancelCauseFunc, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(q.opts.Lease / 3)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
		}
		tag, err := q.pool.Exec(ctx, `UPDATE jobs SET locked_until = now() + make_interval(secs => $3)
			WHERE id = $1 AND locked_by = $2 AND attempts = $4 AND state = 'running'`,
			j.ID, q.opts.NodeID, q.opts.Lease.Seconds(), j.Attempts)
		if err == nil && tag.RowsAffected() == 0 {
			cancel(errLeaseLost)
			return
		}
	}
}

// bg is a short-lived context for bookkeeping that must happen even while shutting down.
func bg() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

func (q *Queue) finish(j Job, state string, jobErr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	var msg *string
	if jobErr != nil {
		s := jobErr.Error()
		msg = &s
	}
	if _, err := q.pool.Exec(ctx, `UPDATE jobs SET state = $3, finished_at = now(), last_error = $4,
		locked_by = NULL, locked_until = NULL WHERE id = $1 AND locked_by = $2 AND attempts = $5`,
		j.ID, q.opts.NodeID, state, msg, j.Attempts); err != nil {
		log.Error("record job result", "err", err)
	}
}

// Backoff returns the delay before retry number attempt (1-based): 2s, 4s, 8s ... capped at 10 minutes.
func Backoff(attempt int) time.Duration {
	d := time.Duration(math.Pow(2, float64(min(attempt, 20)))) * time.Second
	return min(d, 10*time.Minute)
}

func (q *Queue) retry(j Job, jobErr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := q.pool.Exec(ctx, `UPDATE jobs SET state = 'queued', run_at = now() + make_interval(secs => $3), last_error = $4,
		locked_by = NULL, locked_until = NULL WHERE id = $1 AND locked_by = $2 AND attempts = $5`,
		j.ID, q.opts.NodeID, Backoff(j.Attempts).Seconds(), jobErr.Error(), j.Attempts); err != nil {
		log.Error("schedule job retry", "err", err)
	}
}

func (q *Queue) release(j Job, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := q.pool.Exec(ctx, `UPDATE jobs SET state = 'queued', attempts = greatest(attempts - 1, 0),
		locked_by = NULL, locked_until = NULL WHERE id = $1 AND locked_by = $2 AND attempts = $3`,
		j.ID, q.opts.NodeID, j.Attempts); err != nil {
		log.Error("release job", "err", err)
	}
}

// Schedule enqueues kind every interval, cluster-wide: whichever node advances the schedule first enqueues the job,
// so each period runs once however many nodes call Schedule. It blocks until ctx ends.
func (q *Queue) Schedule(ctx context.Context, name string, every time.Duration, kind string, payload any) {
	check := min(every, 30*time.Second)
	for {
		if err := q.tick(ctx, name, every, kind, payload); err != nil && ctx.Err() == nil {
			q.opts.Logger.Warn("schedule tick", "schedule", name, "err", err)
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(check):
		}
	}
}

func (q *Queue) tick(ctx context.Context, name string, every time.Duration, kind string, payload any) error {
	var kick bool
	err := pgx.BeginFunc(ctx, q.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO schedules (name) VALUES ($1) ON CONFLICT DO NOTHING`, name); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE schedules SET next_run_at = now() + make_interval(secs => $2)
			WHERE name = $1 AND next_run_at <= now()`, name, every.Seconds())
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, enqueued, err := Enqueue(ctx, tx, kind, payload, EnqueueOptions{UniqueKey: "schedule:" + name})
		kick = err == nil && enqueued
		return err
	})
	if err == nil && kick {
		q.Kick() // after commit, so the woken worker can see the job
	}
	return err
}

// Prune deletes finished jobs older than age.
func Prune(ctx context.Context, q Querier, age time.Duration) (int64, error) {
	tag, err := q.Exec(ctx, `DELETE FROM jobs WHERE state IN ('succeeded', 'failed') AND finished_at < now() - make_interval(secs => $1)`,
		age.Seconds())
	return tag.RowsAffected(), err
}
