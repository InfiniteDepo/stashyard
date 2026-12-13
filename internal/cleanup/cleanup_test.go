// SPDX-License-Identifier: Apache-2.0

package cleanup_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

type env struct {
	t         *testing.T
	ctx       context.Context
	pool      *pgxpool.Pool
	blobs     *blob.Store
	artifacts *artifact.Store
	repos     *repo.Store
	svc       *cleanup.Service
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	d, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blobs := blob.NewStore(pool, d)
	repos := repo.NewStore(pool, nil, nil, nil)
	return &env{t: t, ctx: context.Background(), pool: pool, blobs: blobs,
		artifacts: artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler)), repos: repos,
		svc: cleanup.New(pool, repos, cleanup.Options{Audit: audit.New(pool, nil)})}
}

func (e *env) repo(r *repo.Repository) *repo.Repository {
	e.t.Helper()
	out, err := e.repos.Create(e.ctx, r)
	if err != nil {
		e.t.Fatal(err)
	}
	return out
}

// put stores content at path, uploaded `age` ago.
func (e *env) put(rp *repo.Repository, path, content string, age time.Duration) *artifact.Artifact {
	e.t.Helper()
	u, err := e.blobs.Ingest(e.ctx, strings.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := e.artifacts.Put(e.ctx, rp.ID, path, u, artifact.PutOptions{Overwrite: true})
	if err != nil {
		e.t.Fatal(err)
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE artifacts SET created_at = now() - make_interval(secs => $2),
		updated_at = now() - make_interval(secs => $2) WHERE id = $1`, a.ID, age.Seconds()); err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) paths(rp *repo.Repository) []string {
	e.t.Helper()
	list, err := e.artifacts.List(e.ctx, rp.ID, "", "", 1000)
	if err != nil {
		e.t.Fatal(err)
	}
	var out []string
	for _, a := range list {
		out = append(out, a.Path)
	}
	return out
}

const day = 24 * time.Hour

func TestRunTrashRestoreAndHolds(t *testing.T) {
	e := setup(t)
	pol := &repo.CleanupPolicy{
		Rules:   []repo.CleanupRule{{Name: "releases", Paths: []string{"releases/**"}, Action: repo.CleanupKeep}},
		Default: &repo.CleanupRule{Name: "old files", Action: repo.CleanupDelete, OlderThan: repo.Period(30 * day)},
	}
	libs := e.repo(&repo.Repository{Name: "libs", Format: "generic", Kind: repo.Local, Cleanup: pol})
	other := e.repo(&repo.Repository{Name: "other", Format: "generic", Kind: repo.Local})
	e.put(libs, "old/a.tgz", "content a", 40*day)
	e.put(libs, "old/shared.tgz", "shared content", 40*day)
	e.put(other, "copy.tgz", "shared content", 0) // the same blob elsewhere: deleting it in libs frees nothing
	e.put(libs, "new/b.tgz", "content b", day)
	e.put(libs, "releases/1.0.tgz", "release", 400*day)
	e.put(libs, "old/held.tgz", "held", 40*day)
	if _, err := e.artifacts.SetLegalHold(e.ctx, libs.ID, "old/held.tgz", true); err != nil {
		t.Fatal(err)
	}

	// Legal hold blocks deletes, overwrites and deleting the repository.
	if err := e.artifacts.Delete(e.ctx, libs.ID, "old/held.tgz"); !errors.Is(err, artifact.ErrHeld) {
		t.Errorf("delete held: %v", err)
	}
	u, _ := e.blobs.Ingest(e.ctx, strings.NewReader("x"), blob.Expect{Size: -1})
	if _, err := e.artifacts.Put(e.ctx, libs.ID, "old/held.tgz", u, artifact.PutOptions{Overwrite: true}); !errors.Is(err, artifact.ErrHeld) {
		t.Errorf("overwrite held: %v", err)
	}
	held, err := e.artifacts.Get(e.ctx, libs.ID, "old/held.tgz")
	if err != nil {
		t.Fatal(err)
	}
	if a, err := e.artifacts.Link(e.ctx, libs.ID, "old/held.tgz", held.Digest, artifact.PutOptions{Overwrite: true}); err != nil || !a.UpdatedAt.Equal(held.UpdatedAt) {
		t.Errorf("relink held with the same content: %v", err) // a no-op, so identical re-pushes succeed
	}
	if err := e.repos.Delete(e.ctx, "libs"); !errors.Is(err, repo.ErrHeld) {
		t.Errorf("delete repository with holds: %v", err)
	}

	// The preview lists exactly what a run deletes and the space it frees.
	pv, err := e.svc.Preview(e.ctx, libs, nil, 0)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Artifacts != 2 || len(pv.Candidates) != 2 || pv.Candidates[0].Path != "old/a.tgz" ||
		pv.FreedBytes != int64(len("content a")) || !pv.Trash || pv.TrashRetention != repo.DefaultTrashRetention ||
		pv.KeptForever != 1 || pv.Protected[cleanup.ProtectLegalHold] != 1 {
		t.Fatalf("preview = %+v candidates %+v", pv, pv.Candidates)
	}
	if pv, _ := e.svc.Preview(e.ctx, libs, nil, 1); len(pv.Candidates) != 1 || !pv.Truncated {
		t.Errorf("limited preview = %+v", pv)
	}
	// An unsaved policy can be previewed too.
	if pv, err := e.svc.Preview(e.ctx, libs, &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete,
		OlderThan: repo.Period(time.Hour), AllowDeleteLatest: true}}, 0); err != nil || pv.Artifacts != 4 {
		t.Errorf("draft preview = %+v, %v", pv, err)
	}

	rec, err := e.svc.Run(e.ctx, libs, cleanup.TriggerManual, "alice")
	if err != nil || rec.Trashed != 2 || rec.Deleted != 0 || rec.State != "succeeded" {
		t.Fatalf("run = %+v, %v", rec, err)
	}
	if got := strings.Join(e.paths(libs), ","); got != "new/b.tgz,old/held.tgz,releases/1.0.tgz" {
		t.Errorf("left = %s", got)
	}
	var audited int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM audit_log WHERE action = 'artifact.cleanup' AND actor = 'alice'
		AND details->>'rule' = 'old files' AND target LIKE 'libs/old/%'`).Scan(&audited)
	if audited != 2 {
		t.Errorf("audit entries = %d", audited)
	}

	// Trashed blobs survive garbage collection.
	if _, err := e.blobs.GC(e.ctx, blob.GCOptions{Grace: -time.Hour}, slog.New(slog.DiscardHandler)); err != nil {
		t.Fatal(err)
	}
	trash, err := e.svc.ListTrash(e.ctx, libs, "", 0, 100)
	if err != nil || len(trash) != 2 || trash[0].Path != "old/a.tgz" || trash[0].Rule != "old files" || trash[0].DeletedBy != "alice" {
		t.Fatalf("trash = %+v, %v", trash, err)
	}
	if page, _ := e.svc.ListTrash(e.ctx, libs, "", trash[0].ID, 100); len(page) != 1 || page[0].Path != "old/shared.tgz" {
		t.Errorf("second page = %+v", page)
	}

	// Restore: the artifact is back with its content, counts as uploaded now, and is not deleted again.
	res, err := e.svc.Restore(e.ctx, libs, []int64{trash[0].ID}, "", "alice", "")
	if err != nil || len(res.Restored) != 1 || len(res.Conflicts) != 0 {
		t.Fatalf("restore = %+v, %v", res, err)
	}
	a, err := e.artifacts.Get(e.ctx, libs.ID, "old/a.tgz")
	if err != nil || time.Since(a.UpdatedAt) > time.Minute {
		t.Fatalf("restored = %+v, %v", a, err)
	}
	rd, err := e.blobs.Open(e.ctx, a.Digest, a.Size, 0, -1)
	if err != nil {
		t.Fatalf("restored blob: %v", err)
	}
	_ = rd.Close()
	if rec, _ := e.svc.Run(e.ctx, libs, cleanup.TriggerManual, "alice"); rec.Trashed != 0 {
		t.Errorf("restored artifact deleted again: %+v", rec)
	}

	// A path that exists again is a conflict, and its trash entry stays.
	e.put(libs, "old/shared.tgz", "new shared", 0)
	if res, _ := e.svc.Restore(e.ctx, libs, nil, "old/", "alice", ""); len(res.Conflicts) != 1 || len(res.Restored) != 0 {
		t.Errorf("conflict restore = %+v", res)
	}

	// Expired entries are purged; purging releases the blob to garbage collection.
	if _, err := e.pool.Exec(e.ctx, `UPDATE trash SET expires_at = now() - interval '1 second'`); err != nil {
		t.Fatal(err)
	}
	if n, err := e.svc.PurgeExpired(e.ctx); err != nil || n != 1 {
		t.Errorf("purge = %d, %v", n, err)
	}
	var purgeAudit string
	if err := e.pool.QueryRow(e.ctx, `SELECT target || ' ' || (details->>'entries') FROM audit_log
		WHERE action = 'cleanup.purge' AND actor = $1`, cleanup.SystemActor).Scan(&purgeAudit); err != nil ||
		purgeAudit != "libs 1" {
		t.Errorf("purge audit = %q, %v", purgeAudit, err)
	}

	// With the trash off, deletes are final.
	pol.Trash = &repo.TrashConfig{Enabled: false}
	pol.Default.OlderThan = repo.Period(time.Hour)
	pol.Default.AllowDeleteLatest = true // tmp/x and new/b.tgz are alone in their folders
	libs.Cleanup = pol
	e.put(libs, "tmp/x", "x", 2*time.Hour)
	if rec, err := e.svc.Run(e.ctx, libs, cleanup.TriggerManual, "alice"); err != nil || rec.Deleted != 2 || rec.Trashed != 0 { // tmp/x and the day-old new/b.tgz
		t.Errorf("run without trash = %+v, %v", rec, err)
	}
	runs, err := e.svc.Runs(e.ctx, libs, 10)
	if err != nil || len(runs) != 3 || runs[0].Deleted != 2 || runs[2].Trashed != 2 {
		t.Errorf("runs = %+v, %v", runs, err)
	}

	if n, err := e.svc.PruneRuns(e.ctx, time.Hour); err != nil || n != 0 {
		t.Errorf("pruned recent runs: %d %v", n, err)
	}

	// Releasing the hold makes the artifact eligible again.
	if _, err := e.artifacts.SetLegalHold(e.ctx, libs.ID, "old/held.tgz", false); err != nil {
		t.Fatal(err)
	}
	if rec, _ := e.svc.Run(e.ctx, libs, cleanup.TriggerManual, "alice"); rec.Deleted != 1 {
		t.Errorf("released hold not cleaned up: %+v", rec)
	}
}

func TestOneRunAtATimeAndScheduling(t *testing.T) {
	e := setup(t)
	pol := &repo.CleanupPolicy{Enabled: true, Default: &repo.CleanupRule{Action: repo.CleanupDelete, OlderThan: repo.Period(day),
		AllowDeleteLatest: true}}
	rp := e.repo(&repo.Repository{Name: "cache", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://files.example.org/"}, Cleanup: pol})
	for _, p := range []string{"a", "b", "c", "d"} {
		e.put(rp, p, p, 2*day)
	}
	// Two "nodes" run at once: each artifact is deleted once, and remote caches skip the trash by default.
	other := cleanup.New(e.pool, e.repos, cleanup.Options{})
	var wg sync.WaitGroup
	total := make([]int, 2)
	for i, s := range []*cleanup.Service{e.svc, other} {
		wg.Go(func() {
			rec, err := s.Run(e.ctx, rp, cleanup.TriggerManual, "admin")
			if err != nil {
				t.Error(err)
			}
			if rec != nil {
				total[i] = rec.Deleted + rec.Trashed
			}
		})
	}
	wg.Wait()
	if total[0]+total[1] != 4 || len(e.paths(rp)) != 0 {
		t.Errorf("deleted %v, left %v", total, e.paths(rp))
	}
	var trashed int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM trash`).Scan(&trashed)
	if trashed != 0 {
		t.Errorf("remote cache used the trash: %d", trashed)
	}

	// The first dispatch only plans the next run.
	if err := e.svc.Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	var next time.Time
	if err := e.pool.QueryRow(e.ctx, `SELECT next_run_at FROM cleanup_schedules WHERE repository_id = $1`, rp.ID).Scan(&next); err != nil ||
		!next.After(time.Now()) {
		t.Fatalf("schedule = %v, %v", next, err)
	}
	jobs := func() int {
		var n int
		_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind = $1`, cleanup.RunJobKind).Scan(&n)
		return n
	}
	if jobs() != 0 {
		t.Fatal("first dispatch queued a run")
	}
	// Once due, concurrent dispatchers on several nodes queue exactly one run.
	if _, err := e.pool.Exec(e.ctx, `UPDATE cleanup_schedules SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	for range 4 {
		wg.Go(func() {
			if err := cleanup.New(e.pool, e.repos, cleanup.Options{}).Dispatch(e.ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := jobs(); n != 1 {
		t.Errorf("queued %d runs", n)
	}
	// A run missed by more than a period (the cluster was down) is skipped: the schedule moves to the next slot.
	if _, err := e.pool.Exec(e.ctx, `DELETE FROM jobs; UPDATE cleanup_schedules SET next_run_at = now() - interval '2 days'`); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(e.ctx, `SELECT next_run_at FROM cleanup_schedules`).Scan(&next); err != nil || !next.After(time.Now()) {
		t.Errorf("missed schedule = %v, %v", next, err)
	}
	if n := jobs(); n != 0 {
		t.Errorf("missed run queued %d runs", n)
	}
	// Disabling the policy drops the schedule.
	rp.Cleanup.Enabled = false
	if _, err := e.repos.Update(e.ctx, "cache", rp); err != nil {
		t.Fatal(err)
	}
	if err := e.svc.Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM cleanup_schedules`).Scan(&left)
	if left != 0 {
		t.Errorf("schedules left = %d", left)
	}
}

// waitBlocked waits until some other session waits on a lock, so the test knows the racing call reached it.
func (e *env) waitBlocked() {
	e.t.Helper()
	for range 500 {
		var n int
		if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND datname = current_database() AND pid <> pg_backend_pid()`).Scan(&n); err != nil {
			e.t.Fatal(err)
		}
		if n > 0 {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	e.t.Fatal("the racing call never blocked")
}

// TestHoldSetConcurrentlyBlocksDeletes sets a hold in a transaction that commits while an artifact delete and a
// repository delete wait on it: both must see the hold.
func TestHoldSetConcurrentlyBlocksDeletes(t *testing.T) {
	e := setup(t)
	rp := e.repo(&repo.Repository{Name: "racy", Format: "generic", Kind: repo.Local})
	e.put(rp, "a.tgz", "a", time.Hour)

	hold := func() (commit func()) {
		tx, err := e.pool.Begin(e.ctx)
		if err != nil {
			t.Fatal(err)
		}
		// What SetLegalHold does, left open.
		if _, err := tx.Exec(e.ctx, "SELECT 1 FROM repositories WHERE id = $1 FOR SHARE", rp.ID); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(e.ctx, "UPDATE artifacts SET legal_hold = true WHERE repository_id = $1", rp.ID); err != nil {
			t.Fatal(err)
		}
		return func() {
			if err := tx.Commit(e.ctx); err != nil {
				t.Fatal(err)
			}
		}
	}
	race := func(name string, del func() error) {
		commit := hold()
		done := make(chan error, 1)
		go func() { done <- del() }()
		e.waitBlocked()
		commit()
		if err := <-done; !errors.Is(err, artifact.ErrHeld) && !errors.Is(err, repo.ErrHeld) {
			t.Errorf("%s during a hold: %v", name, err)
		}
		if _, err := e.artifacts.SetLegalHold(e.ctx, rp.ID, "a.tgz", false); err != nil {
			t.Fatal(err)
		}
	}
	race("artifact delete", func() error { return e.artifacts.Delete(e.ctx, rp.ID, "a.tgz") })
	race("repository delete", func() error { return e.repos.Delete(e.ctx, "racy") })
	if got := e.paths(rp); len(got) != 1 {
		t.Errorf("artifacts = %v", got)
	}
}

// TestReleaseCreatedDuringRun pins an artifact in a release whose transaction commits while a cleanup run waits to
// delete it: the run must see the release and keep the artifact.
func TestReleaseCreatedDuringRun(t *testing.T) {
	e := setup(t)
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Name: "old", Action: repo.CleanupDelete, OlderThan: repo.Period(day),
		AllowDeleteLatest: true}}
	rp := e.repo(&repo.Repository{Name: "pinned", Format: "generic", Kind: repo.Local, Cleanup: pol})
	e.put(rp, "a.tgz", "a", 2*day)
	e.put(rp, "b.tgz", "b", 2*day)

	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	// What a release does for each artifact it pins, left open.
	if _, err := tx.Exec(e.ctx, "UPDATE artifacts SET release_refs = release_refs + 1 WHERE repository_id = $1 AND path = 'a.tgz'",
		rp.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var rec *cleanup.RunRecord
	go func() {
		var err error
		rec, err = e.svc.Run(e.ctx, rp, cleanup.TriggerManual, "alice")
		done <- err
	}()
	e.waitBlocked()
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if got := e.paths(rp); len(got) != 1 || got[0] != "a.tgz" {
		t.Errorf("artifacts = %v, want the released a.tgz only", got)
	}
	if rec.Deleted+rec.Trashed != 1 || rec.Skipped != 1 {
		t.Errorf("run = %+v, want b.tgz removed and a.tgz skipped", rec)
	}
}
