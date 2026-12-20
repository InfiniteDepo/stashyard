// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strconv"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Job kinds.
const (
	// RunJobKind runs one repository's policy; payload RunPayload.
	RunJobKind = "cleanup.run"
	// DispatchJobKind enqueues the runs that are due.
	DispatchJobKind = "cleanup.dispatch"
	// PurgeJobKind deletes expired trash.
	PurgeJobKind = "cleanup.purge"
)

// Run triggers.
const (
	TriggerSchedule = "schedule"
	TriggerManual   = "manual"
)

// SystemActor is the audit actor of scheduled runs and trash expiry.
const SystemActor = "system:cleanup"

// ErrNoPolicy means the repository has no cleanup policy to run.
var ErrNoPolicy = fmt.Errorf("%w: the repository has no cleanup policy", httpx.ErrBadRequest)

// ErrReplica means the repository is a replica: it holds what its home site holds, and cleanup runs there
// (ADR 0018).
var ErrReplica = fmt.Errorf("%w: cleanup does not run on a replica; its home site's cleanup deletes here too",
	httpx.ErrConflict)

func init() {
	// A trashed artifact keeps its blob until it is restored or purged.
	blob.ReferenceChecks = append(blob.ReferenceChecks, "EXISTS (SELECT 1 FROM trash WHERE blob_digest = $1)")
}

// Protector lets a format keep artifacts beyond the rules, for example the layers of a kept image. It returns the
// ids it protects with a short reason.
type Protector func(ctx context.Context, q db.Conn, rp *repo.Repository, items []Item) (map[int64]string, error)

// Planner replaces the default plan for repositories of a format whose artifacts are not deleted one by one,
// such as container images, where rules apply to tags and manifests and layers follow. It receives the protections
// of registered protectors and must honour legal holds.
type Planner func(p *repo.CleanupPolicy, items []Item, external map[int64]string, now time.Time) *Plan

var (
	protectorsMu sync.RWMutex
	protectors   = map[string][]Protector{}
	planners     = map[string]Planner{}
)

// RegisterPlanner sets the planner of a format. Formats call it at init time.
func RegisterPlanner(format string, p Planner) {
	protectorsMu.Lock()
	defer protectorsMu.Unlock()
	planners[format] = p
}

// RegisterProtector adds a protector for repositories of a format. Formats call it at init time.
func RegisterProtector(format string, p Protector) {
	protectorsMu.Lock()
	defer protectorsMu.Unlock()
	protectors[format] = append(protectors[format], p)
}

// Service previews and runs cleanup policies and manages the trash.
type Service struct {
	pool  *pgxpool.Pool
	repos *repo.Store
	audit *audit.Log
	log   *slog.Logger
	kick  func()
	now   func() time.Time
	hook  artifact.Hook
	// builds and retention are for build retention (builds.go).
	builds    *builds.Store
	retention func() *repo.BuildRetention
}

// Options configures a Service.
type Options struct {
	Audit *audit.Log
	// Kick wakes the job workers after jobs are enqueued.
	Kick   func()
	Logger *slog.Logger
	// Now is the clock, for tests.
	Now func() time.Time
	// Hook sees the deletions and restores, as the artifact store's hook sees uploads and deletions (exports).
	Hook artifact.Hook
	// Builds and BuildRetention, the current setting (nil for none), enable build retention (ADR 0022).
	Builds         *builds.Store
	BuildRetention func() *repo.BuildRetention
}

// New returns a Service.
func New(pool *pgxpool.Pool, repos *repo.Store, opts Options) *Service {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Kick == nil {
		opts.Kick = func() {}
	}
	if opts.BuildRetention == nil {
		opts.BuildRetention = func() *repo.BuildRetention { return nil }
	}
	return &Service{pool: pool, repos: repos, audit: opts.Audit, log: opts.Logger, kick: opts.Kick, now: opts.Now,
		hook: opts.Hook, builds: opts.Builds, retention: opts.BuildRetention}
}

// load reads the artifacts of the repository, ordered by id: every one, or those at paths if it is not nil.
func load(ctx context.Context, q db.Conn, repoID int64, paths []string) ([]Item, error) {
	rows, err := q.Query(ctx, `SELECT id, path, blob_digest, size, updated_at, last_downloaded_at, coalesce(purl, ''),
		legal_hold, release_refs > 0, release_refs > 0 AND NOT EXISTS (SELECT 1 FROM virtual_release_artifacts v
			WHERE v.repository_id = artifacts.repository_id AND v.path = artifacts.path),
		CASE WHEN metadata = '{}' THEN NULL ELSE metadata END FROM artifacts
		WHERE repository_id = $1 AND ($2::text[] IS NULL OR path = ANY($2)) ORDER BY id`, repoID, paths)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var items []Item
	for rows.Next() {
		var it Item
		if err := rows.Scan(&it.ID, &it.Path, &it.Digest, &it.Size, &it.Updated, &it.LastDownloaded, &it.PURL, &it.Hold, &it.InRelease, &it.InBuild, &it.Meta); err != nil {
			return nil, err
		}
		items = append(items, it)
	}
	return items, rows.Err()
}

func (s *Service) plan(ctx context.Context, q db.Conn, rp *repo.Repository, p *repo.CleanupPolicy) (*Plan, error) {
	items, err := load(ctx, q, rp.ID, nil)
	if err != nil {
		return nil, err
	}
	external := map[int64]string{}
	for _, it := range items {
		switch {
		case it.InBuild:
			external[it.ID] = ProtectBuild
		case it.InRelease:
			external[it.ID] = ProtectRelease
		}
	}
	if err := protect(ctx, q, rp, items, external); err != nil {
		return nil, err
	}
	protectorsMu.RLock()
	planner := planners[rp.Format]
	protectorsMu.RUnlock()
	if planner != nil {
		return planner(p, items, external, s.now()), nil
	}
	return Compute(p, items, external, s.now()), nil
}

// protect adds the protections of the format's protectors to external.
func protect(ctx context.Context, q db.Conn, rp *repo.Repository, items []Item, external map[int64]string) error {
	protectorsMu.RLock()
	ps := protectors[rp.Format]
	protectorsMu.RUnlock()
	for _, prot := range ps {
		m, err := prot(ctx, q, rp, items)
		if err != nil {
			return err
		}
		for id, why := range m {
			external[id] = why
		}
	}
	return nil
}

// Maintained returns, of the artifacts at paths in rp, those the server generates or refreshes itself (metadata a
// format's protectors keep from cleanup, such as a remote's cached indexes), by path, with the protector's reason.
func Maintained(ctx context.Context, q db.Conn, rp *repo.Repository, paths []string) (map[string]string, error) {
	items, err := load(ctx, q, rp.ID, paths)
	if err != nil {
		return nil, err
	}
	external := map[int64]string{}
	if err := protect(ctx, q, rp, items, external); err != nil {
		return nil, err
	}
	out := map[string]string{}
	for _, it := range items {
		if why, ok := external[it.ID]; ok {
			out[it.Path] = why
		}
	}
	return out, nil
}

// Preview is a dry run: what the next run would delete and the space it would free.
type Preview struct {
	Repository  string              `json:"repository"`
	GeneratedAt time.Time           `json:"generatedAt"`
	Policy      *repo.CleanupPolicy `json:"policy"`
	*Plan
	// FreedBytes is the storage the deletes free: blobs no other artifact, in any repository, or the trash still
	// uses. With the trash on it is freed when the trash retention ends.
	FreedBytes int64 `json:"freedBytes"`
	// Trash reports whether deletes go to the trash, and for how long they can be restored.
	Trash          bool        `json:"trash"`
	TrashRetention repo.Period `json:"trashRetention,omitempty"`
	// Candidates lists the artifacts to delete, by path, up to the requested limit.
	Candidates []Candidate `json:"candidates"`
	Truncated  bool        `json:"truncated"`
}

// Preview plans a run of policy (the repository's own when nil) without changing anything.
func (s *Service) Preview(ctx context.Context, rp *repo.Repository, policy *repo.CleanupPolicy, limit int) (*Preview, error) {
	if rp.Kind == repo.Virtual {
		return nil, fmt.Errorf("%w: virtual repositories store nothing to clean up", httpx.ErrBadRequest)
	}
	if policy == nil {
		policy = rp.Cleanup
	} else if err := policy.Validate(); err != nil {
		return nil, err
	}
	plan, err := s.plan(ctx, s.pool, rp, policy)
	if err != nil {
		return nil, err
	}
	freed, err := freedBytes(ctx, s.pool, plan.Delete)
	if err != nil {
		return nil, err
	}
	trash, ret := policy.TrashFor(rp.Kind)
	out := &Preview{Repository: rp.Name, GeneratedAt: s.now().UTC(), Policy: policy, Plan: plan, FreedBytes: freed,
		Trash: trash, Candidates: plan.Delete}
	if trash {
		out.TrashRetention = repo.Period(ret)
	}
	if limit > 0 && len(out.Candidates) > limit {
		out.Candidates, out.Truncated = out.Candidates[:limit], true
	}
	if out.Candidates == nil {
		out.Candidates = []Candidate{}
	}
	return out, nil
}

// freedBytes sums the sizes of the deleted artifacts' blobs that nothing else references.
func freedBytes(ctx context.Context, q db.Conn, del []Candidate) (int64, error) {
	if len(del) == 0 {
		return 0, nil
	}
	ids := make([]int64, len(del))
	digests := make([]string, len(del))
	for i, c := range del {
		ids[i], digests[i] = c.ID, c.Digest
	}
	var n int64
	err := q.QueryRow(ctx, `SELECT coalesce(sum(b.size), 0) FROM blobs b
		WHERE b.digest IN (SELECT DISTINCT unnest($1::text[]))
		AND NOT EXISTS (SELECT 1 FROM artifacts a WHERE a.blob_digest = b.digest AND NOT (a.id = ANY($2)))
		AND NOT EXISTS (SELECT 1 FROM trash t WHERE t.blob_digest = b.digest)`, digests, ids).Scan(&n)
	return n, err
}

// RunPayload is the payload of a RunJobKind job.
type RunPayload struct {
	Repository string `json:"repository"`
	Trigger    string `json:"trigger"`
	Actor      string `json:"actor"`
}

// RunRecord is one run in a repository's history.
type RunRecord struct {
	ID         int64      `json:"id"`
	Trigger    string     `json:"trigger"`
	Actor      string     `json:"actor"`
	State      string     `json:"state"`
	StartedAt  time.Time  `json:"startedAt"`
	FinishedAt *time.Time `json:"finishedAt,omitempty"`
	Deleted    int        `json:"deleted"`
	Trashed    int        `json:"trashed"`
	Skipped    int        `json:"skipped"`
	Bytes      int64      `json:"bytes"`
	Error      string     `json:"error,omitempty"`
}

// UniqueKey is the job key that keeps one queued or running cleanup per repository.
func UniqueKey(repoID int64) string { return "cleanup:" + strconv.FormatInt(repoID, 10) }

// Enqueue queues a run of the repository's policy. queued is false if one is already queued or running.
func (s *Service) Enqueue(ctx context.Context, q jobs.Querier, rp *repo.Repository, trigger, actor string) (id int64, queued bool, err error) {
	if rp.IsReplica() {
		return 0, false, ErrReplica
	}
	if rp.Cleanup == nil {
		return 0, false, ErrNoPolicy
	}
	id, queued, err = jobs.Enqueue(ctx, q, RunJobKind, RunPayload{Repository: rp.Name, Trigger: trigger, Actor: actor},
		jobs.EnqueueOptions{UniqueKey: UniqueKey(rp.ID)})
	if err == nil && queued {
		s.kick()
	}
	return id, queued, err
}

// batchSize is how many artifacts one delete transaction handles.
const batchSize = 500

// Run applies the repository's policy now. Only one run per repository happens at a time across the cluster: if
// another node is running it, Run returns (nil, nil).
func (s *Service) Run(ctx context.Context, rp *repo.Repository, trigger, actor string) (*RunRecord, error) {
	if rp.IsReplica() {
		return nil, ErrReplica
	}
	if rp.Cleanup == nil || rp.Kind == repo.Virtual {
		return nil, ErrNoPolicy
	}
	var rec *RunRecord
	acquired, err := db.TryLock(ctx, s.pool, db.LockKey("cleanup", strconv.FormatInt(rp.ID, 10)), func(ctx context.Context, conn *pgxpool.Conn) error {
		var err error
		rec, err = s.run(ctx, conn, rp, trigger, actor)
		return err
	})
	if err != nil || !acquired {
		return nil, err
	}
	return rec, nil
}

func (s *Service) run(ctx context.Context, conn *pgxpool.Conn, rp *repo.Repository, trigger, actor string) (*RunRecord, error) {
	rec := &RunRecord{Trigger: trigger, Actor: actor, State: "running"}
	if err := conn.QueryRow(ctx, `INSERT INTO cleanup_runs (repository_id, trigger, actor) VALUES ($1, $2, $3)
		RETURNING id, started_at`, rp.ID, trigger, actor).Scan(&rec.ID, &rec.StartedAt); err != nil {
		return nil, err
	}
	runErr := s.execute(ctx, conn, rp, rec)
	rec.State = "succeeded"
	if runErr != nil {
		rec.State, rec.Error = "failed", runErr.Error()
	}
	// Record the outcome even if the job's context ended.
	fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 10*time.Second)
	defer cancel()
	if err := conn.QueryRow(fctx, `UPDATE cleanup_runs SET state = $2, finished_at = now(), deleted = $3, trashed = $4,
		skipped = $5, bytes = $6, error = $7 WHERE id = $1 RETURNING finished_at`, rec.ID, rec.State, rec.Deleted,
		rec.Trashed, rec.Skipped, rec.Bytes, rec.Error).Scan(&rec.FinishedAt); err != nil && runErr == nil {
		runErr = err
	}
	if s.audit != nil {
		s.audit.Record(fctx, audit.Entry{Actor: actor, Action: "cleanup.run", Target: rp.Name, Success: runErr == nil,
			Details: map[string]any{"run": rec.ID, "trigger": trigger, "deleted": rec.Deleted, "trashed": rec.Trashed,
				"skipped": rec.Skipped, "bytes": rec.Bytes, "error": rec.Error}})
	}
	s.log.Info("cleanup run finished", "repo", rp.Name, "run", rec.ID, "trigger", trigger, "state", rec.State,
		"deleted", rec.Deleted, "trashed", rec.Trashed, "skipped", rec.Skipped, "bytes", rec.Bytes)
	return rec, runErr
}

func (s *Service) execute(ctx context.Context, conn *pgxpool.Conn, rp *repo.Repository, rec *RunRecord) error {
	plan, err := s.plan(ctx, conn, rp, rp.Cleanup)
	if err != nil {
		return err
	}
	trash, retention := rp.Cleanup.TrashFor(rp.Kind)
	// Delete in rounds: a candidate goes once everything that references it is gone, and is skipped if any of
	// those was skipped.
	planned := make(map[int64]bool, len(plan.Delete))
	for _, c := range plan.Delete {
		planned[c.ID] = true
	}
	gone, skipped := map[int64]bool{}, map[int64]bool{}
	pending := plan.Delete
	for len(pending) > 0 {
		var ready, later []Candidate
		for _, c := range pending {
			switch waiting, blocked := deps(c, planned, gone, skipped); {
			case blocked:
				skipped[c.ID] = true
				rec.Skipped++
			case waiting:
				later = append(later, c)
			default:
				ready = append(ready, c)
			}
		}
		if len(ready) == 0 { // a reference cycle: leave the rest
			rec.Skipped += len(later)
			return nil
		}
		for start := 0; start < len(ready); start += batchSize {
			batch := ready[start:min(start+batchSize, len(ready))]
			deleted, bytes, err := s.deleteBatch(ctx, conn, rp, rec, batch, trash, retention)
			if err != nil {
				return err
			}
			for _, id := range deleted {
				gone[id] = true
			}
			for _, c := range batch {
				if !gone[c.ID] {
					skipped[c.ID] = true
				}
			}
			if trash {
				rec.Trashed += len(deleted)
			} else {
				rec.Deleted += len(deleted)
			}
			rec.Bytes += bytes
			rec.Skipped += len(batch) - len(deleted)
		}
		pending = later
	}
	return nil
}

// deps reports whether a candidate still waits for a planned candidate that references it, and whether one of
// those was skipped.
func deps(c Candidate, planned, gone, skipped map[int64]bool) (waiting, blocked bool) {
	for _, id := range c.DependsOn {
		switch {
		case skipped[id]:
			return false, true
		case planned[id] && !gone[id]:
			waiting = true
		}
	}
	return waiting, false
}

// deleteBatch deletes the planned artifacts that are unchanged since planning (not overwritten, not put under
// hold), moving them to the trash if it is on, with an audit entry for each naming its rule. It returns the IDs
// and size deleted.
func (s *Service) deleteBatch(ctx context.Context, conn *pgxpool.Conn, rp *repo.Repository, rec *RunRecord,
	batch []Candidate, trash bool, retention time.Duration) ([]int64, int64, error) {
	ids := make([]int64, len(batch))
	updated := make([]time.Time, len(batch))
	digests := make([]string, len(batch))
	rules := make([]string, len(batch))
	for i, c := range batch {
		ids[i], updated[i], digests[i], rules[i] = c.ID, c.Updated, c.Digest, c.Rule
	}
	var deleted []int64
	var paths []string
	var bytes int64
	err := pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
		// Lock the rows by path first, the order a release locks the rows it pins, so a release created now and
		// this batch wait for each other instead of deadlocking. The delete below then sees any release committed
		// meanwhile.
		if _, err := tx.Exec(ctx, `SELECT 1 FROM artifacts WHERE id = ANY($1) AND repository_id = $2
			ORDER BY path FOR UPDATE`, ids, rp.ID); err != nil {
			return err
		}
		err := tx.QueryRow(ctx, `WITH c AS (
				SELECT * FROM unnest($1::bigint[], $2::timestamptz[], $3::text[], $4::text[]) AS c(id, updated, digest, rule)
			), d AS (
				DELETE FROM artifacts a USING c
				WHERE a.id = c.id AND a.repository_id = $5 AND a.updated_at = c.updated AND a.blob_digest = c.digest
					AND NOT a.legal_hold AND a.release_refs = 0
				RETURNING a.*, c.rule
			), t AS (
				INSERT INTO trash (repository_id, path, blob_digest, size, content_type, metadata, purl, licenses,
					published_at, created_at, updated_at, last_downloaded_at, download_count, uploaded_by, expires_at,
					deleted_by, rule, run_id)
				SELECT repository_id, path, blob_digest, size, content_type, metadata, purl, licenses, published_at,
					created_at, updated_at, last_downloaded_at, download_count, uploaded_by,
					now() + make_interval(secs => $7), $8, rule, $9
				FROM d WHERE $6
			), au AS (
				INSERT INTO audit_log (actor, action, target, details)
				SELECT $8, 'artifact.cleanup', $10 || '/' || path,
					jsonb_build_object('rule', rule, 'run', $9::bigint, 'trash', $6::boolean, 'size', size)
				FROM d
			)
			SELECT coalesce(array_agg(id), '{}'), coalesce(array_agg(path), '{}'), coalesce(sum(size), 0) FROM d`,
			ids, updated, digests, rules, rp.ID, trash, retention.Seconds(), rec.Actor, rec.ID, rp.Name).
			Scan(&deleted, &paths, &bytes)
		if err != nil || s.hook == nil {
			return err
		}
		for _, p := range paths {
			if err := s.hook.InTx(ctx, tx, artifact.Change{RepositoryID: rp.ID, Path: p, Deleted: true}); err != nil {
				return err
			}
		}
		return nil
	})
	if err == nil && s.hook != nil && len(paths) > 0 {
		s.hook.Committed()
	}
	return deleted, bytes, err
}

// Runs returns the repository's most recent runs, newest first.
func (s *Service) Runs(ctx context.Context, rp *repo.Repository, limit int) ([]RunRecord, error) {
	rows, err := s.pool.Query(ctx, `SELECT id, trigger, actor, state, started_at, finished_at, deleted, trashed, skipped,
		bytes, error FROM cleanup_runs WHERE repository_id = $1 ORDER BY id DESC LIMIT $2`, rp.ID, limit)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (RunRecord, error) {
		var r RunRecord
		err := row.Scan(&r.ID, &r.Trigger, &r.Actor, &r.State, &r.StartedAt, &r.FinishedAt, &r.Deleted, &r.Trashed,
			&r.Skipped, &r.Bytes, &r.Error)
		return r, err
	})
}

// Dispatch enqueues the scheduled runs that are due. Each repository's next run time is advanced in the same
// statement that claims it, so concurrent dispatchers on several nodes enqueue each run once.
func (s *Service) Dispatch(ctx context.Context) error {
	all, err := s.repos.List(ctx)
	if err != nil {
		return err
	}
	now := s.now()
	enabled := []int64{}
	var errs []error
	for _, rp := range all {
		if rp.Cleanup == nil || !rp.Cleanup.Enabled || rp.Kind == repo.Virtual || rp.IsReplica() {
			continue
		}
		enabled = append(enabled, rp.ID)
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			due, err := claimDue(ctx, tx, repoSchedule, rp.ID, rp.Cleanup.Schedule, now)
			if err != nil || due.IsZero() {
				return err
			}
			if now.Sub(due) > rp.Cleanup.Schedule.Period() {
				// Missed by more than a period (the cluster was down or dispatch disabled): wait for the next
				// slot rather than running every overdue repository at once, off schedule.
				s.log.Info("skipped missed cleanup run", "repo", rp.Name, "due", due)
				return nil
			}
			_, _, err = jobs.Enqueue(ctx, tx, RunJobKind, RunPayload{Repository: rp.Name, Trigger: TriggerSchedule,
				Actor: SystemActor}, jobs.EnqueueOptions{UniqueKey: UniqueKey(rp.ID)})
			return err
		})
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", rp.Name, err))
		}
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM cleanup_schedules WHERE NOT (repository_id = ANY($1))`, enabled); err != nil {
		errs = append(errs, err)
	}
	if err := s.dispatchBuilds(ctx, now); err != nil {
		errs = append(errs, fmt.Errorf("build retention: %w", err))
	}
	s.kick()
	return errors.Join(errs...)
}

// scheduleTable names a table of next run times: the table and its key column.
type scheduleTable struct{ table, key string }

var (
	repoSchedule  = scheduleTable{"cleanup_schedules", "repository_id"}
	buildSchedule = scheduleTable{"build_retention_schedule", "singleton"}
)

// claimDue reads, in tx, the next run time of the schedule sched at key and, if it has come, advances it and
// returns the time it was due; otherwise it returns the zero time. On first sight, or after the schedule changed,
// it plans the next occurrence without running now. Advancing in the statement that claims it lets concurrent
// dispatchers on several nodes enqueue each run once.
func claimDue(ctx context.Context, tx pgx.Tx, t scheduleTable, key any, sched *repo.CleanupSchedule, now time.Time) (time.Time, error) {
	spec, next := sched.Spec(), sched.Next(now)
	// The table and column names are constants above.
	if _, err := tx.Exec(ctx, `INSERT INTO `+t.table+` (`+t.key+`, spec, next_run_at) VALUES ($1, $2, $3)
		ON CONFLICT (`+t.key+`) DO UPDATE SET spec = excluded.spec, next_run_at = excluded.next_run_at
		WHERE `+t.table+`.spec <> excluded.spec`, key, spec, next); err != nil {
		return time.Time{}, err
	}
	var due time.Time
	if err := tx.QueryRow(ctx, `SELECT next_run_at FROM `+t.table+` WHERE `+t.key+` = $1 FOR UPDATE`, key).
		Scan(&due); err != nil {
		return time.Time{}, err
	}
	if due.After(now) {
		return time.Time{}, nil
	}
	_, err := tx.Exec(ctx, `UPDATE `+t.table+` SET next_run_at = $2 WHERE `+t.key+` = $1`, key, next)
	return due, err
}

// RunJob is the handler of RunJobKind jobs.
func (s *Service) RunJob(ctx context.Context, j jobs.Job) error {
	var p RunPayload
	if err := json.Unmarshal(j.Payload, &p); err != nil {
		return jobs.Permanent(err)
	}
	rp, err := s.repos.Get(ctx, p.Repository)
	if errors.Is(err, repo.ErrNotFound) {
		return nil
	}
	if err != nil {
		return err
	}
	if rp.Cleanup == nil {
		return nil // the policy was removed after the run was queued
	}
	_, err = s.Run(ctx, rp, p.Trigger, p.Actor)
	if err != nil {
		return jobs.Permanent(err) // recorded in the run history; the next scheduled run tries again
	}
	return nil
}

// PruneRuns deletes the run history of cleanup and build retention older than age.
func (s *Service) PruneRuns(ctx context.Context, age time.Duration) (int64, error) {
	var n int64
	for _, table := range []string{"cleanup_runs", "build_retention_runs"} {
		tag, err := s.pool.Exec(ctx, `DELETE FROM `+table+` WHERE started_at < now() - make_interval(secs => $1)
			AND state <> 'running'`, age.Seconds())
		n += tag.RowsAffected()
		if err != nil {
			return n, err
		}
	}
	return n, nil
}
