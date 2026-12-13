// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"log/slog"
	"sync"
	"sync/atomic"
	"testing"
	"testing/fstest"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

var discard = slog.New(slog.DiscardHandler)

func TestMigrateUpDownUp(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}

	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatalf("up: %v", err)
	}
	assertVersion(t, pool, len(migs))
	assertTable(t, pool, "artifacts", true)
	assertTable(t, pool, "artifacts_path_trgm", true) // pg_trgm is available in the test database

	// Running again is a no-op.
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatalf("second up: %v", err)
	}

	if err := db.MigrateDown(ctx, pool, discard, 0); err != nil {
		t.Fatalf("down: %v", err)
	}
	assertVersion(t, pool, 0)
	assertTable(t, pool, "artifacts", false)
	assertTable(t, pool, "artifacts_path_trgm", false)

	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatalf("up again: %v", err)
	}
	assertVersion(t, pool, len(migs))
}

func TestMigrateConcurrentNodes(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	var wg sync.WaitGroup
	errs := make(chan error, 8)
	for range 8 {
		wg.Go(func() { errs <- db.Migrate(ctx, pool, discard) })
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Errorf("concurrent migrate: %v", err)
		}
	}
	migs, _ := db.Migrations()
	assertVersion(t, pool, len(migs))
}

func TestMigrateSchemaAhead(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	if _, err := pool.Exec(ctx, "INSERT INTO schema_migrations (version, name) VALUES (9999, 'future')"); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Errorf("Migrate with a newer schema should succeed for rolling upgrades, got %v", err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 0); err == nil {
		t.Error("MigrateDown from a newer schema should refuse")
	}
}

func TestLocks(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	key := db.LockKey("test", "lock")

	var inside atomic.Int32
	var maxInside atomic.Int32
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			err := db.WithLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error {
				n := inside.Add(1)
				if n > maxInside.Load() {
					maxInside.Store(n)
				}
				time.Sleep(20 * time.Millisecond)
				inside.Add(-1)
				return nil
			})
			if err != nil {
				t.Errorf("WithLock: %v", err)
			}
		})
	}
	wg.Wait()
	if maxInside.Load() != 1 {
		t.Errorf("%d holders inside the lock at once, want 1", maxInside.Load())
	}

	// TryLock fails fast while another session holds the lock.
	held := make(chan struct{})
	release := make(chan struct{})
	go func() {
		_ = db.WithLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error {
			close(held)
			<-release
			return nil
		})
	}()
	<-held
	got, err := db.TryLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error { return nil })
	if err != nil || got {
		t.Errorf("TryLock while held = %v, %v; want false, nil", got, err)
	}
	close(release)
	time.Sleep(50 * time.Millisecond)
	ran := false
	got, err = db.TryLock(ctx, pool, key, func(ctx context.Context, _ *pgxpool.Conn) error { ran = true; return nil })
	if err != nil || !got || !ran {
		t.Errorf("TryLock after release = %v, %v (ran %v)", got, err, ran)
	}
}

func TestChecker(t *testing.T) {
	pool := dbtest.Empty(t)
	c := db.Checker{Pool: pool}
	if c.Name() != "database" {
		t.Errorf("Name = %q", c.Name())
	}
	if err := c.Check(context.Background()); err != nil {
		t.Errorf("Check: %v", err)
	}
}

func TestOpenErrors(t *testing.T) {
	ctx := context.Background()
	if _, err := db.Open(ctx, db.Config{}); err == nil {
		t.Error("Open without URL should fail")
	}
	if _, err := db.Open(ctx, db.Config{URL: "::not a url"}); err == nil {
		t.Error("Open with a bad URL should fail")
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	if _, err := db.Open(cctx, db.Config{URL: "postgres://u:p@192.0.2.1:5432/db?connect_timeout=1"}); err == nil {
		t.Error("Open against an unreachable host should fail")
	}
}

func TestLockKeyStable(t *testing.T) {
	k1, k2 := db.LockKey("a", "b"), db.LockKey("a", "b")
	if k1 != k2 {
		t.Error("LockKey not deterministic")
	}
	if db.LockKey("ab", "") == db.LockKey("a", "b") {
		t.Error("LockKey must separate parts")
	}
}

func TestLoadMigrationsValidation(t *testing.T) {
	cases := map[string]fstest.MapFS{
		"bad name": {"m/1_x.up.sql": {Data: []byte("")}},
		"missing down": {
			"m/0001_a.up.sql": {Data: []byte("SELECT 1")},
		},
		"gap": {
			"m/0001_a.up.sql": {Data: []byte("SELECT 1")}, "m/0001_a.down.sql": {Data: []byte("SELECT 1")},
			"m/0003_c.up.sql": {Data: []byte("SELECT 1")}, "m/0003_c.down.sql": {Data: []byte("SELECT 1")},
		},
		"two names": {
			"m/0001_a.up.sql": {Data: []byte("SELECT 1")}, "m/0001_b.down.sql": {Data: []byte("SELECT 1")},
		},
	}
	for name, fsys := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := db.LoadMigrationsForTest(fsys, "m"); err == nil {
				t.Error("want error")
			}
		})
	}
}

func assertVersion(t *testing.T, pool *pgxpool.Pool, want int) {
	t.Helper()
	got, err := db.SchemaVersion(context.Background(), pool)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("schema version = %d, want %d", got, want)
	}
}

func assertTable(t *testing.T, pool *pgxpool.Pool, name string, want bool) {
	t.Helper()
	var exists bool
	if err := pool.QueryRow(context.Background(), "SELECT to_regclass($1) IS NOT NULL", name).Scan(&exists); err != nil {
		t.Fatal(err)
	}
	if exists != want {
		t.Errorf("table %s exists = %v, want %v", name, exists, want)
	}
}

// TestServerKeepAlives: every connection asks the server to probe it and to drop it once the peer is silent, so a
// lock held by a node that vanished is released in seconds (the HA test TestNodePartitionedWithLock shows it).
func TestServerKeepAlives(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	want := map[string]string{"tcp_keepalives_idle": "10", "tcp_keepalives_interval": "5", "tcp_keepalives_count": "3",
		"tcp_user_timeout": "30000"}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for name, v := range want {
		var got string
		if err := conn.QueryRow(ctx, "SELECT current_setting($1)", name).Scan(&got); err != nil {
			t.Fatal(err)
		}
		if got != v {
			t.Errorf("%s = %s, want %s", name, got, v)
		}
	}
}
