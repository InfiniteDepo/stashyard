// SPDX-License-Identifier: Apache-2.0

// Package export copies files uploaded to generic local repositories to export targets: Azure Blob containers and
// S3 buckets (ADR 0016, docs/how-to/export-targets.md).
//
// It is an outbox. The artifact store calls the Service's hook inside the transaction that commits an upload,
// overwrite or deletion, and the hook inserts one export_outbox row per export target of the repository, so a
// committed change is never left unexported, whatever happens to the node afterwards. Workers on every node claim
// due rows with FOR UPDATE SKIP LOCKED under a lease that they extend while copying (like the job queue, ADR 0006):
// a node that dies loses its leases and another node exports its rows. Changes of one file at one target are
// exported in order, and a newer change supersedes older ones not yet exported. A failed export is retried with
// exponential backoff and jitter; after its last attempt its row is marked failed and kept until retried.
package export

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math/rand/v2"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/metrics"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func init() {
	// A queued or failed export keeps its content stored until it is exported, retried or dropped.
	blob.ReferenceChecks = append(blob.ReferenceChecks, "EXISTS (SELECT 1 FROM export_outbox WHERE digest = $1)")
}

// Options configures a Service.
type Options struct {
	// NodeID identifies this node in locked_by.
	NodeID string
	// Workers is the number of exports run at once on this node; 0 runs none here (other nodes export).
	Workers int
	// Poll is how often idle workers look for work.
	Poll time.Duration
	// Lease is how long a claim lasts without a heartbeat.
	Lease time.Duration
	// MaxAttempts is how often an export is tried before it is marked failed.
	MaxAttempts int
	// BackoffBase and BackoffMax bound the delay before a retry: BackoffBase doubled per attempt, up to
	// BackoffMax, of which a random half is waited (jitter).
	BackoffBase, BackoffMax time.Duration
	// ShutdownGrace is how long running exports may continue after Run's context ends before they are cancelled
	// and released.
	ShutdownGrace time.Duration
	Logger        *slog.Logger
}

// Service is the outbox hook, the workers and the status API of exports.
type Service struct {
	pool    *pgxpool.Pool
	repos   *repo.Store
	blobs   *blob.Store
	opts    Options
	wake    chan struct{}
	targets *targetCache
}

var _ artifact.Hook = (*Service)(nil)

// New returns a Service. Set it as the artifact store's hook and call Run.
func New(pool *pgxpool.Pool, repos *repo.Store, blobs *blob.Store, opts Options) *Service {
	if opts.Workers < 0 {
		opts.Workers = 0
	}
	if opts.Poll <= 0 {
		opts.Poll = time.Second
	}
	if opts.Lease <= 0 {
		opts.Lease = time.Minute
	}
	if opts.MaxAttempts <= 0 {
		opts.MaxAttempts = 10
	}
	if opts.BackoffBase <= 0 {
		opts.BackoffBase = 5 * time.Second
	}
	if opts.BackoffMax <= 0 {
		opts.BackoffMax = time.Hour
	}
	if opts.ShutdownGrace <= 0 {
		opts.ShutdownGrace = 20 * time.Second
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	return &Service{pool: pool, repos: repos, blobs: blobs, opts: opts, wake: make(chan struct{}, 1),
		targets: newTargetCache(repos.Box().Open)}
}

// InTx queues one export per matching export target of the change's repository, in the transaction that commits
// the change: uploads and overwrites go to every target, deletions to targets with deletes set. Repositories that
// are not generic local ones have no targets.
func (s *Service) InTx(ctx context.Context, tx pgx.Tx, c artifact.Change) error {
	op := opPut
	if c.Deleted {
		op = opDelete
	}
	_, err := tx.Exec(ctx, `INSERT INTO export_outbox (repository_id, target, path, op, digest, size, content_type)
		SELECT r.id, t->>'name', $2, $3, nullif($4, ''), CASE WHEN $3 = 'put' THEN $5::bigint END, nullif($6, '')
		FROM repositories r
		CROSS JOIN LATERAL jsonb_array_elements(coalesce(r.config->'exportTargets', '[]'::jsonb)) t
		WHERE r.id = $1 AND r.kind = 'local' AND r.format = 'generic'
		  AND ($3 = 'put' OR coalesce((t->>'deletes')::boolean, false))`,
		c.RepositoryID, c.Path, op, c.Digest, c.Size, c.ContentType)
	if err != nil {
		return fmt.Errorf("queue exports: %w", err)
	}
	return nil
}

// Committed implements artifact.Hook: it wakes an idle worker on this node.
func (s *Service) Committed() { s.Kick() }

// Kick wakes an idle worker.
func (s *Service) Kick() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

const (
	opPut    = "put"
	opDelete = "delete"
)

// row is a claimed outbox row.
type row struct {
	ID          int64
	RepoID      int64
	Target      string
	Path        string
	Op          string
	Digest      string
	Size        int64
	ContentType string
	Attempts    int
	CreatedAt   time.Time
	// ClaimedAt is when this node asked for the claim, no later than the lease it set started.
	ClaimedAt time.Time
}

// Run exports until ctx ends, then lets running exports finish for up to ShutdownGrace before cancelling them and
// releasing their rows.
func (s *Service) Run(ctx context.Context) {
	var wg sync.WaitGroup
	for range s.opts.Workers {
		wg.Go(func() { s.worker(ctx) })
	}
	wg.Wait()
}

func (s *Service) worker(ctx context.Context) {
	for ctx.Err() == nil {
		r, ok, err := s.claim(ctx)
		if err != nil && ctx.Err() == nil {
			s.opts.Logger.Warn("claim export", "err", Redact(err))
		}
		if !ok {
			select {
			case <-ctx.Done():
			case <-s.wake:
			case <-time.After(s.opts.Poll):
			}
			continue
		}
		s.run(ctx, r)
	}
}

// claim takes the oldest due row whose file has no older change still to export at the same target, so the changes
// of one file are exported in order.
func (s *Service) claim(ctx context.Context) (row, bool, error) {
	var r row
	var digest, contentType *string
	var size *int64
	r.ClaimedAt = time.Now()
	err := s.pool.QueryRow(ctx, `
		UPDATE export_outbox SET state = 'running', attempts = attempts + 1, locked_by = $1,
			locked_until = now() + make_interval(secs => $2), updated_at = now()
		WHERE id = (
			SELECT o.id FROM export_outbox o
			WHERE ((o.state = 'pending' AND o.run_at <= now()) OR (o.state = 'running' AND o.locked_until < now()))
			  AND NOT EXISTS (SELECT 1 FROM export_outbox p
				WHERE p.repository_id = o.repository_id AND p.target = o.target AND p.path = o.path
				  AND p.id < o.id AND p.state <> 'failed')
			ORDER BY o.run_at, o.id
			LIMIT 1
			FOR UPDATE SKIP LOCKED)
		RETURNING id, repository_id, target, path, op, digest, size, content_type, attempts, created_at`,
		s.opts.NodeID, s.opts.Lease.Seconds()).Scan(&r.ID, &r.RepoID, &r.Target, &r.Path, &r.Op, &digest, &size,
		&contentType, &r.Attempts, &r.CreatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return row{}, false, nil
	}
	if err != nil {
		return row{}, false, err
	}
	if digest != nil {
		r.Digest = *digest
	}
	if size != nil {
		r.Size = *size
	}
	if contentType != nil {
		r.ContentType = *contentType
	}
	return r, true, nil
}

var (
	errLeaseLost = errors.New("export lease lost")
	errShutdown  = errors.New("node shutting down")
	// errSkip ends an export with nothing to do: the target was removed, or a newer change of the file supersedes it.
	errSkip = errors.New("export skipped")
)

func (s *Service) run(ctx context.Context, r row) {
	log := s.opts.Logger.With("export", r.ID, "repositoryID", r.RepoID, "target", r.Target, "path", r.Path,
		"op", r.Op, "attempt", r.Attempts)
	if r.Attempts > s.opts.MaxAttempts {
		// Re-claimed after a crash with no attempts left.
		s.fail(r, errors.New("lease expired after the last attempt"), log)
		metrics.Exports.WithLabelValues("failed").Inc()
		return
	}
	expCtx, cancel := context.WithCancelCause(context.WithoutCancel(ctx))
	defer cancel(nil)
	stopGrace := context.AfterFunc(ctx, func() {
		t := time.NewTimer(s.opts.ShutdownGrace)
		select {
		case <-t.C:
			cancel(errShutdown)
		case <-expCtx.Done():
			t.Stop()
		}
	})
	defer stopGrace()
	hbDone := make(chan struct{})
	go s.heartbeat(expCtx, r, cancel, hbDone)

	start := time.Now()
	err := Redact(s.export(expCtx, r))
	cancel(nil)
	<-hbDone

	var result string
	switch {
	case errors.Is(context.Cause(expCtx), errLeaseLost):
		result = "lease_lost"
		log.Warn("export lease lost; another node may run it")
	case err == nil || errors.Is(err, errSkip):
		result = "succeeded"
		if err != nil {
			result = "skipped"
		}
		s.done(r, log)
		log.Info("export "+result, "duration", time.Since(start).String())
	case errors.Is(context.Cause(expCtx), errShutdown):
		result = "released"
		log.Info("export interrupted by shutdown; releasing")
		s.release(r, log)
	case jobs.IsPermanent(err) || r.Attempts >= s.opts.MaxAttempts:
		result = "failed"
		log.Error("export failed", "err", err)
		s.fail(r, err, log)
	default:
		result = "retry"
		log.Warn("export failed; will retry", "err", err)
		s.retry(r, err, log)
	}
	metrics.Exports.WithLabelValues(result).Inc()
}

// export copies the row's content to its target, or deletes the file there.
func (s *Service) export(ctx context.Context, r row) error {
	var name string
	err := s.pool.QueryRow(ctx, "SELECT name FROM repositories WHERE id = $1", r.RepoID).Scan(&name)
	if errors.Is(err, pgx.ErrNoRows) {
		return errSkip // deleted with its outbox rows meanwhile
	}
	if err != nil {
		return err
	}
	rp, err := s.repos.Get(metrics.WithoutRequest(ctx), name)
	if errors.Is(err, repo.ErrNotFound) {
		return errSkip
	}
	if err != nil {
		return err
	}
	t, ok := rp.ExportTarget(r.Target)
	if !ok {
		return errSkip
	}
	var newer bool
	if err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM export_outbox
		WHERE repository_id = $1 AND target = $2 AND path = $3 AND id > $4)`, r.RepoID, r.Target, r.Path, r.ID).
		Scan(&newer); err != nil {
		return err
	}
	if newer {
		return errSkip
	}
	// A failed export retried after a newer change of the file was exported (and its row deleted) must not write
	// old content over it, or delete a file uploaded again: export only what the repository holds now.
	var current *string
	err = s.pool.QueryRow(ctx, "SELECT blob_digest FROM artifacts WHERE repository_id = $1 AND path = $2",
		r.RepoID, r.Path).Scan(&current)
	if err != nil && !errors.Is(err, pgx.ErrNoRows) {
		return err
	}
	if (r.Op == opDelete && current != nil) || (r.Op == opPut && (current == nil || *current != r.Digest)) {
		return errSkip
	}
	dst, err := s.targets.get(ctx, rp, t)
	if err != nil {
		return jobs.Permanent(fmt.Errorf("export target %s: %w", t.Name, err))
	}
	key := t.Key(r.Path)
	if r.Op == opDelete {
		return describe(t, dst.Delete(ctx, key))
	}
	rc, err := s.blobs.OpenOnce(ctx, r.Digest, r.Size)
	if errors.Is(err, blob.ErrNotFound) {
		return jobs.Permanent(fmt.Errorf("the content %s is no longer stored: %w", r.Digest, err))
	}
	if err != nil {
		return fmt.Errorf("read %s: %w", r.Digest, err)
	}
	defer func() { _ = rc.Close() }()
	return describe(t, dst.Put(ctx, key, rc, Object{Size: r.Size, Digest: r.Digest, ContentType: r.ContentType}))
}

// describe names the target in an error.
func describe(t repo.ExportTarget, err error) error {
	if err == nil {
		return nil
	}
	where := "azure container " + t.Container + " of account " + t.Account
	if t.Type == repo.ExportS3 {
		where = "s3 bucket " + t.Bucket
	}
	msg := fmt.Errorf("export target %s (%s): %w", t.Name, where, err)
	if IsPermanent(err) {
		return jobs.Permanent(msg)
	}
	return msg
}

func (s *Service) heartbeat(ctx context.Context, r row, cancel context.CancelCauseFunc, done chan<- struct{}) {
	defer close(done)
	t := time.NewTicker(s.opts.Lease / 3)
	defer t.Stop()
	// The lease runs from the claim, and from the start of each successful renewal. Once it has run out without a
	// renewal (the database is unreachable), another node may take the export over: stop, rather than write
	// alongside it. The expiry has a timer of its own, so a renewal stuck on a dead connection cannot delay it, and
	// each renewal is bounded by a third of the lease.
	expiry := time.NewTimer(time.Until(r.ClaimedAt.Add(s.opts.Lease)))
	defer expiry.Stop()
	type renewal struct {
		start time.Time
		rows  int64
		err   error
	}
	results := make(chan renewal, 1)
	renewing := false
	for {
		select {
		case <-ctx.Done():
			return
		case <-expiry.C:
			s.opts.Logger.Warn("export lease not renewed in time; stopping", "export", r.ID)
			cancel(errLeaseLost)
			return
		case <-t.C:
			if renewing {
				continue
			}
			renewing = true
			go func() {
				start := time.Now()
				rctx, rcancel := context.WithTimeout(ctx, s.opts.Lease/3)
				defer rcancel()
				tag, err := s.pool.Exec(rctx, `UPDATE export_outbox SET locked_until = now() + make_interval(secs => $3)
					WHERE id = $1 AND locked_by = $2 AND attempts = $4 AND state = 'running'`,
					r.ID, s.opts.NodeID, s.opts.Lease.Seconds(), r.Attempts)
				results <- renewal{start: start, rows: tag.RowsAffected(), err: err}
			}()
		case res := <-results:
			renewing = false
			switch {
			case res.err != nil:
				s.opts.Logger.Debug("renew export lease", "export", r.ID, "err", res.err)
			case res.rows == 0:
				cancel(errLeaseLost)
				return
			default:
				expiry.Reset(time.Until(res.start.Add(s.opts.Lease)))
			}
		}
	}
}

// bg is a short-lived context for bookkeeping that must happen even while shutting down.
func bg() (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.Background(), 10*time.Second)
}

// done deletes the exported row, and older failed rows of the same file and target, which it supersedes.
func (s *Service) done(r row, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `DELETE FROM export_outbox
		WHERE repository_id = $1 AND target = $2 AND path = $3
		  AND ((id = $4 AND locked_by = $5 AND attempts = $6) OR (id < $4 AND state = 'failed'))`,
		r.RepoID, r.Target, r.Path, r.ID, s.opts.NodeID, r.Attempts); err != nil {
		log.Error("record export result", "err", err)
	}
}

func (s *Service) fail(r row, expErr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE export_outbox SET state = 'failed', last_error = $4, locked_by = NULL,
		locked_until = NULL, updated_at = now() WHERE id = $1 AND locked_by = $2 AND attempts = $3`,
		r.ID, s.opts.NodeID, r.Attempts, truncate(Redact(expErr).Error())); err != nil {
		log.Error("record export failure", "err", err)
	}
}

func (s *Service) retry(r row, expErr error, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE export_outbox SET state = 'pending', run_at = now() + make_interval(secs => $4),
		last_error = $5, locked_by = NULL, locked_until = NULL, updated_at = now()
		WHERE id = $1 AND locked_by = $2 AND attempts = $3`,
		r.ID, s.opts.NodeID, r.Attempts, Backoff(r.Attempts, s.opts.BackoffBase, s.opts.BackoffMax).Seconds(),
		truncate(Redact(expErr).Error())); err != nil {
		log.Error("schedule export retry", "err", err)
	}
}

func (s *Service) release(r row, log *slog.Logger) {
	ctx, cancel := bg()
	defer cancel()
	if _, err := s.pool.Exec(ctx, `UPDATE export_outbox SET state = 'pending', attempts = greatest(attempts - 1, 0),
		locked_by = NULL, locked_until = NULL WHERE id = $1 AND locked_by = $2 AND attempts = $3`,
		r.ID, s.opts.NodeID, r.Attempts); err != nil {
		log.Error("release export", "err", err)
	}
}

// Backoff returns the delay before retry number attempt (1-based): base doubled per attempt, capped at maxDelay,
// with "equal jitter": half of it fixed and the other half random, so nodes retrying a failed target together do
// not stay in step.
func Backoff(attempt int, base, maxDelay time.Duration) time.Duration {
	d := maxDelay
	if attempt < 1 {
		attempt = 1
	}
	if attempt <= 40 {
		if e := base << (attempt - 1); e > 0 && e < maxDelay {
			d = e
		}
	}
	half := d / 2
	return half + rand.N(d-half+1) //nolint:gosec // G404: jitter, not security
}

// truncate bounds a stored error message.
func truncate(s string) string {
	const maxLen = 2000
	if len(s) > maxLen {
		return s[:maxLen] + "..."
	}
	return s
}

// Status summarizes a repository's exports.
type Status struct {
	// Pending counts exports waiting or running, including those waiting to be retried.
	Pending int64 `json:"pending"`
	// Failed counts exports that used all their attempts.
	Failed int64 `json:"failed"`
	// LastError is the most recent error of a pending or failed export, and LastErrorAt when it happened.
	LastError   string     `json:"lastError,omitempty"`
	LastErrorAt *time.Time `json:"lastErrorAt,omitempty"`
	// FailedExports lists failed exports, newest first.
	FailedExports []Entry `json:"failedExports"`
}

// Entry is one export in the outbox.
type Entry struct {
	ID        int64     `json:"id"`
	Target    string    `json:"target"`
	Path      string    `json:"path"`
	Op        string    `json:"op"`
	Attempts  int       `json:"attempts"`
	LastError string    `json:"lastError,omitempty"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Status returns the export status of a repository, with up to limit failed exports.
func (s *Service) Status(ctx context.Context, repoID int64, limit int) (*Status, error) {
	st := &Status{FailedExports: []Entry{}}
	if err := s.pool.QueryRow(ctx, `SELECT count(*) FILTER (WHERE state <> 'failed'), count(*) FILTER (WHERE state = 'failed')
		FROM export_outbox WHERE repository_id = $1`, repoID).Scan(&st.Pending, &st.Failed); err != nil {
		return nil, err
	}
	var at time.Time
	err := s.pool.QueryRow(ctx, `SELECT last_error, updated_at FROM export_outbox
		WHERE repository_id = $1 AND last_error IS NOT NULL ORDER BY updated_at DESC LIMIT 1`, repoID).
		Scan(&st.LastError, &at)
	switch {
	case err == nil:
		st.LastErrorAt = &at
	case !errors.Is(err, pgx.ErrNoRows):
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT id, target, path, op, attempts, coalesce(last_error, ''), created_at, updated_at
		FROM export_outbox WHERE repository_id = $1 AND state = 'failed' ORDER BY updated_at DESC, id DESC LIMIT $2`,
		repoID, limit)
	if err != nil {
		return nil, err
	}
	list, err := pgx.CollectRows(rows, pgx.RowToStructByPos[Entry])
	if err != nil {
		return nil, err
	}
	if list != nil {
		st.FailedExports = list
	}
	return st, nil
}

// Retry queues failed exports of a repository again with a fresh set of attempts: those with the given ids, or all
// of them when ids is empty. It returns how many were queued.
func (s *Service) Retry(ctx context.Context, repoID int64, ids []int64) (int64, error) {
	if ids == nil {
		ids = []int64{}
	}
	tag, err := s.pool.Exec(ctx, `UPDATE export_outbox SET state = 'pending', attempts = 0, run_at = now(),
		last_error = NULL, updated_at = now()
		WHERE repository_id = $1 AND state = 'failed' AND (cardinality($2::bigint[]) = 0 OR id = ANY($2))`, repoID, ids)
	if err != nil {
		return 0, err
	}
	if tag.RowsAffected() > 0 {
		s.Kick()
	}
	return tag.RowsAffected(), nil
}
