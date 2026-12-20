// SPDX-License-Identifier: Apache-2.0

package cleanup_test

import (
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestDispatchBuildRetention: the cleanup dispatcher schedules build retention like a repository's policy: the
// first dispatch plans, a due run is queued once across concurrent dispatchers, a missed one is skipped, and
// removing the setting drops the schedule.
func TestDispatchBuildRetention(t *testing.T) {
	e := setup(t)
	var mu sync.Mutex
	setting := &repo.BuildRetention{Rules: []repo.BuildRetentionRule{{Builds: []string{"**"}, KeepLatest: 1}}}
	current := func() *repo.BuildRetention {
		mu.Lock()
		defer mu.Unlock()
		return setting
	}
	svc := func() *cleanup.Service {
		return cleanup.New(e.pool, e.repos, cleanup.Options{Builds: builds.NewStore(e.pool, e.artifacts),
			BuildRetention: current})
	}
	jobs := func() int {
		var n int
		_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM jobs WHERE kind = $1`, cleanup.BuildRunJobKind).Scan(&n)
		return n
	}
	if err := svc().Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	var next time.Time
	if err := e.pool.QueryRow(e.ctx, `SELECT next_run_at FROM build_retention_schedule`).Scan(&next); err != nil ||
		!next.After(time.Now()) || jobs() != 0 {
		t.Fatalf("first dispatch: next %v, %v, jobs %d", next, err, jobs())
	}
	if _, err := e.pool.Exec(e.ctx, `UPDATE build_retention_schedule SET next_run_at = now() - interval '1 minute'`); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 4 {
		wg.Go(func() {
			if err := svc().Dispatch(e.ctx); err != nil {
				t.Error(err)
			}
		})
	}
	wg.Wait()
	if n := jobs(); n != 1 {
		t.Errorf("queued %d runs", n)
	}
	if _, err := e.pool.Exec(e.ctx, `DELETE FROM jobs; UPDATE build_retention_schedule SET next_run_at = now() - interval '2 days'`); err != nil {
		t.Fatal(err)
	}
	if err := svc().Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := e.pool.QueryRow(e.ctx, `SELECT next_run_at FROM build_retention_schedule`).Scan(&next); err != nil ||
		!next.After(time.Now()) || jobs() != 0 {
		t.Errorf("missed run: next %v, %v, jobs %d", next, err, jobs())
	}
	mu.Lock()
	setting = nil
	mu.Unlock()
	if err := svc().Dispatch(e.ctx); err != nil {
		t.Fatal(err)
	}
	var left int
	_ = e.pool.QueryRow(e.ctx, `SELECT count(*) FROM build_retention_schedule`).Scan(&left)
	if left != 0 {
		t.Errorf("schedules left = %d", left)
	}
}
