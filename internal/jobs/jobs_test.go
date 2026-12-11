// SPDX-License-Identifier: Apache-2.0

package jobs_test

import (
	"context"
	"encoding/json"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/jobs"
)

func newQueue(pool *pgxpool.Pool, node string, mod func(*jobs.Options)) *jobs.Queue {
	o := jobs.Options{NodeID: node, Workers: 2, Lease: 3 * time.Second, Poll: 20 * time.Millisecond, ShutdownGrace: time.Second}
	if mod != nil {
		mod(&o)
	}
	return jobs.New(pool, o)
}

func state(t *testing.T, pool *pgxpool.Pool, id int64) (st string, attempts int, lastErr *string) {
	t.Helper()
	if err := pool.QueryRow(context.Background(), "SELECT state, attempts, last_error FROM jobs WHERE id = $1", id).
		Scan(&st, &attempts, &lastErr); err != nil {
		t.Fatal(err)
	}
	return
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(15 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

func run(t *testing.T, q *jobs.Queue) context.CancelFunc {
	t.Helper()
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() { q.Run(ctx); close(done) }()
	t.Cleanup(func() { cancel(); <-done })
	return cancel
}

func TestEnqueueAndRun(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := newQueue(pool, "node-a", nil)
	got := make(chan string, 1)
	q.Register("greet", func(_ context.Context, j jobs.Job) error {
		var p struct{ Name string }
		if err := json.Unmarshal(j.Payload, &p); err != nil {
			return err
		}
		got <- p.Name
		return nil
	})
	id, ok, err := jobs.Enqueue(ctx, pool, "greet", map[string]string{"Name": "example"}, jobs.EnqueueOptions{})
	if err != nil || !ok {
		t.Fatalf("Enqueue = %v, %v", ok, err)
	}
	run(t, q)
	select {
	case name := <-got:
		if name != "example" {
			t.Errorf("payload name = %q", name)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("job did not run")
	}
	waitFor(t, "succeeded", func() bool { s, _, _ := state(t, pool, id); return s == "succeeded" })
}

func TestUniqueKey(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	_, ok1, err := jobs.Enqueue(ctx, pool, "cleanup", nil, jobs.EnqueueOptions{UniqueKey: "cleanup:repo-a"})
	if err != nil || !ok1 {
		t.Fatal(ok1, err)
	}
	_, ok2, err := jobs.Enqueue(ctx, pool, "cleanup", nil, jobs.EnqueueOptions{UniqueKey: "cleanup:repo-a"})
	if err != nil || ok2 {
		t.Errorf("second enqueue with same key: enqueued=%v err=%v", ok2, err)
	}
	_, ok3, _ := jobs.Enqueue(ctx, pool, "cleanup", nil, jobs.EnqueueOptions{UniqueKey: "cleanup:repo-b"})
	if !ok3 {
		t.Error("different key should enqueue")
	}
	if _, _, err := jobs.Enqueue(ctx, pool, "bad", func() {}, jobs.EnqueueOptions{}); err == nil {
		t.Error("unencodable payload should fail")
	}
}

func TestRetryThenFail(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := newQueue(pool, "node-a", nil)
	var calls atomic.Int32
	q.Register("flaky", func(context.Context, jobs.Job) error {
		calls.Add(1)
		return errors.New("upstream down")
	})
	id, _, _ := jobs.Enqueue(ctx, pool, "flaky", nil, jobs.EnqueueOptions{MaxAttempts: 2})
	run(t, q)
	waitFor(t, "first attempt", func() bool { return calls.Load() >= 1 })
	// Skip the backoff wait.
	waitFor(t, "requeue", func() bool { s, _, _ := state(t, pool, id); return s == "queued" })
	if _, err := pool.Exec(ctx, "UPDATE jobs SET run_at = now() WHERE id = $1", id); err != nil {
		t.Fatal(err)
	}
	q.Kick()
	waitFor(t, "failed", func() bool { s, _, _ := state(t, pool, id); return s == "failed" })
	_, attempts, lastErr := state(t, pool, id)
	if attempts != 2 || lastErr == nil || *lastErr != "upstream down" {
		t.Errorf("attempts=%d lastErr=%v", attempts, lastErr)
	}
}

func TestPermanentAndPanic(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := newQueue(pool, "node-a", nil)
	q.Register("perm", func(context.Context, jobs.Job) error { return jobs.Permanent(errors.New("bad payload")) })
	q.Register("boom", func(context.Context, jobs.Job) error { panic("kaboom") })
	p, _, _ := jobs.Enqueue(ctx, pool, "perm", nil, jobs.EnqueueOptions{})
	b, _, _ := jobs.Enqueue(ctx, pool, "boom", nil, jobs.EnqueueOptions{MaxAttempts: 1})
	run(t, q)
	waitFor(t, "permanent failure", func() bool { s, _, _ := state(t, pool, p); return s == "failed" })
	waitFor(t, "panic failure", func() bool { s, _, _ := state(t, pool, b); return s == "failed" })
	if _, _, e := state(t, pool, b); e == nil || *e != "panic: kaboom" {
		t.Errorf("panic error = %v", e)
	}
}

func TestOnlyKnownKinds(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	q := newQueue(pool, "old-node", nil)
	q.Register("known", func(context.Context, jobs.Job) error { return nil })
	id, _, _ := jobs.Enqueue(ctx, pool, "from-newer-release", nil, jobs.EnqueueOptions{})
	run(t, q)
	time.Sleep(300 * time.Millisecond)
	if s, _, _ := state(t, pool, id); s != "queued" {
		t.Errorf("unknown kind state = %s, want queued (left for newer nodes)", s)
	}
}

// TestCrashedNodeJobIsReclaimed simulates a node dying mid-job: its lease expires and another node runs the job.
func TestCrashedNodeJobIsReclaimed(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	id, _, _ := jobs.Enqueue(ctx, pool, "work", nil, jobs.EnqueueOptions{})
	// "node-dead" claimed it and vanished: running with an expired lease.
	if _, err := pool.Exec(ctx, `UPDATE jobs SET state = 'running', attempts = 1, locked_by = 'node-dead',
		locked_until = now() - interval '1 second' WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	q := newQueue(pool, "node-b", nil)
	var ran atomic.Bool
	q.Register("work", func(context.Context, jobs.Job) error { ran.Store(true); return nil })
	run(t, q)
	waitFor(t, "reclaimed job to succeed", func() bool { s, _, _ := state(t, pool, id); return s == "succeeded" })
	if !ran.Load() {
		t.Error("handler did not run")
	}
	if _, attempts, _ := state(t, pool, id); attempts != 2 {
		t.Errorf("attempts = %d, want 2", attempts)
	}
}

func TestHeartbeatKeepsLongJobLeased(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	id, _, _ := jobs.Enqueue(ctx, pool, "long", nil, jobs.EnqueueOptions{})
	var runs atomic.Int32
	handler := func(ctx context.Context, _ jobs.Job) error {
		runs.Add(1)
		select {
		case <-time.After(1500 * time.Millisecond): // longer than the lease
		case <-ctx.Done():
		}
		return nil
	}
	short := func(o *jobs.Options) { o.Lease = 600 * time.Millisecond }
	a := newQueue(pool, "node-a", short)
	b := newQueue(pool, "node-b", short)
	a.Register("long", handler)
	b.Register("long", handler)
	run(t, a)
	run(t, b)
	waitFor(t, "long job to succeed", func() bool { s, _, _ := state(t, pool, id); return s == "succeeded" })
	if n := runs.Load(); n != 1 {
		t.Errorf("long job ran %d times, want 1 (heartbeat must keep the lease)", n)
	}
}

// TestLeaseIsPerClaim: when a job is re-claimed by another worker of the same node (simulated by bumping its
// attempt), the first worker must notice it lost the lease, even though locked_by still names its node.
func TestLeaseIsPerClaim(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	id, _, _ := jobs.Enqueue(ctx, pool, "work", nil, jobs.EnqueueOptions{})
	lost := make(chan bool, 1)
	q := newQueue(pool, "node-a", func(o *jobs.Options) { o.Lease = 600 * time.Millisecond; o.Workers = 1 })
	q.Register("work", func(ctx context.Context, _ jobs.Job) error {
		if _, err := pool.Exec(ctx, "UPDATE jobs SET attempts = attempts + 1 WHERE id = $1", id); err != nil {
			return err
		}
		select {
		case <-ctx.Done():
			lost <- true
		case <-time.After(3 * time.Second):
			lost <- false
		}
		return nil
	})
	run(t, q)
	if !<-lost {
		t.Error("worker kept running a job whose claim was taken over")
	}
	if s, _, _ := state(t, pool, id); s == "succeeded" {
		t.Error("stale claim recorded the job result")
	}
}

func TestShutdownReleasesJob(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	id, _, _ := jobs.Enqueue(ctx, pool, "slow", nil, jobs.EnqueueOptions{})
	q := newQueue(pool, "node-a", func(o *jobs.Options) { o.ShutdownGrace = 100 * time.Millisecond })
	started := make(chan struct{})
	q.Register("slow", func(ctx context.Context, _ jobs.Job) error {
		close(started)
		<-ctx.Done()
		return ctx.Err()
	})
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	go func() { q.Run(runCtx); close(done) }()
	<-started
	cancel()
	select {
	case <-done:
	case <-time.After(10 * time.Second):
		t.Fatal("Run did not return after shutdown grace")
	}
	s, attempts, _ := state(t, pool, id)
	if s != "queued" || attempts != 0 {
		t.Errorf("after shutdown state=%s attempts=%d, want queued 0", s, attempts)
	}
}

func TestScheduleRunsOncePerPeriodAcrossNodes(t *testing.T) {
	pool := dbtest.New(t)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var wg sync.WaitGroup
	for _, node := range []string{"a", "b", "c"} {
		q := newQueue(pool, node, nil)
		wg.Go(func() { q.Schedule(ctx, "gc", time.Hour, "gc", nil) })
	}
	time.Sleep(500 * time.Millisecond)
	cancel()
	wg.Wait()
	var n int
	if err := pool.QueryRow(context.Background(), "SELECT count(*) FROM jobs WHERE kind = 'gc'").Scan(&n); err != nil {
		t.Fatal(err)
	}
	if n != 1 {
		t.Errorf("%d gc jobs enqueued by 3 nodes in one period, want 1", n)
	}
}

func TestPruneAndBackoff(t *testing.T) {
	pool := dbtest.New(t)
	ctx := context.Background()
	if _, err := pool.Exec(ctx, `INSERT INTO jobs (kind, state, finished_at) VALUES
		('old', 'succeeded', now() - interval '8 days'), ('new', 'succeeded', now()), ('q', 'queued', NULL)`); err != nil {
		t.Fatal(err)
	}
	n, err := jobs.Prune(ctx, pool, 7*24*time.Hour)
	if err != nil || n != 1 {
		t.Errorf("Prune = %d, %v; want 1", n, err)
	}
	if jobs.Backoff(1) != 2*time.Second || jobs.Backoff(3) != 8*time.Second || jobs.Backoff(50) != 10*time.Minute {
		t.Errorf("Backoff = %v %v %v", jobs.Backoff(1), jobs.Backoff(3), jobs.Backoff(50))
	}
}
