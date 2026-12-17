// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestDropBlobDigestIndexMigration: migration 0023 drops the index on artifacts (blob_digest) alone. It gives up
// after its lock_timeout rather than queue behind a transaction that holds artifacts, leaving the schema at 0022
// and the index in place; it runs once that transaction ends. Lookups by content alone then use the index on
// (blob_digest, repository_id). It migrates down and up again cleanly.
func TestDropBlobDigestIndexMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 22); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `
		WITH r AS (INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id),
		b AS (INSERT INTO blobs (digest, size) SELECT 'sha256:' || encode(sha256(g::text::bytea), 'hex'), g
			FROM generate_series(1, 2000) g RETURNING digest, size)
		INSERT INTO artifacts (repository_id, path, blob_digest, size) SELECT r.id, 'f/' || b.size, b.digest, b.size
		FROM r, b`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "ANALYZE artifacts"); err != nil {
		t.Fatal(err)
	}

	// A transaction that has read artifacts holds a lock the drop must wait for.
	tx, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := tx.Exec(ctx, "SELECT count(*) FROM artifacts"); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	// Without a lock_timeout the migration would wait for the transaction forever.
	waitCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	err = db.Migrate(waitCtx, pool, discard)
	cancel()
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "55P03" { // lock_not_available
		t.Fatalf("migrating behind an open transaction: %v", err)
	}
	if d := time.Since(start); d < 9*time.Second || d > 30*time.Second {
		t.Errorf("gave up after %s, want about the 10s lock_timeout", d)
	}
	if v, err := db.SchemaVersion(ctx, pool); err != nil || v != 22 {
		t.Errorf("schema version after the timeout = %d, %v; want 22", v, err)
	}
	if !indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("artifacts_blob_digest was dropped although the migration gave up")
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}

	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("artifacts_blob_digest still exists after 0023")
	}
	if !indexExists(ctx, t, pool, "artifacts_blob_digest_repository") {
		t.Error("artifacts_blob_digest_repository is gone")
	}
	// A lookup by content alone (is this blob still referenced?) reads the index on (blob_digest, repository_id).
	plan := explain(ctx, t, pool, `SELECT 1 FROM artifacts WHERE blob_digest = 'sha256:`+strings.Repeat("0", 64)+`'`)
	if !strings.Contains(plan, "artifacts_blob_digest_repository") {
		t.Errorf("a lookup by content alone does not use artifacts_blob_digest_repository:\n%s", plan)
	}

	if err := db.MigrateDown(ctx, pool, discard, 22); err != nil {
		t.Fatal(err)
	}
	if !indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("migrating down did not build artifacts_blob_digest again")
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("artifacts_blob_digest exists after migrating up again")
	}
}

func indexExists(ctx context.Context, t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

func explain(ctx context.Context, t *testing.T, pool *pgxpool.Pool, query string) string {
	t.Helper()
	rows, err := pool.Query(ctx, "EXPLAIN "+query)
	if err != nil {
		t.Fatal(err)
	}
	var lines []string
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, l)
	}
	if err := rows.Err(); err != nil {
		t.Fatal(err)
	}
	return strings.Join(lines, "\n")
}
