// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestDropBlobDigestIndexMigration: migration 0023 drops the index on artifacts (blob_digest) alone CONCURRENTLY.
// Behind a transaction that holds artifacts open, it waits, and reads and writes of artifacts go on meanwhile; two
// nodes migrating at once do not deadlock. Once the transaction ends it is done. It is safe to run again over an
// invalid index of the name, as a crash part way leaves; so is migrating down, which builds the index again.
func TestDropBlobDigestIndexMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 22); err != nil {
		t.Fatal(err)
	}
	// 2,000 files of their own content, and one more copy of the first (for a unique index to fail on).
	if _, err := pool.Exec(ctx, `
		WITH r AS (INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id),
		b AS (INSERT INTO blobs (digest, size) SELECT 'sha256:' || encode(sha256(g::text::bytea), 'hex'), g
			FROM generate_series(1, 2000) g RETURNING digest, size)
		INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT r.id, 'f/' || b.size, b.digest, b.size FROM r, b
		UNION ALL SELECT r.id, 'copy', b.digest, b.size FROM r, b WHERE b.size = 1`); err != nil {
		t.Fatal(err)
	}
	if !indexValid(ctx, t, pool, "artifacts_blob_digest") {
		t.Fatal("no artifacts_blob_digest at migration 22")
	}

	// A transaction holds artifacts open, and two nodes start, both migrating.
	blocker, err := pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer blocker.Rollback(ctx) //nolint:errcheck // rolled back below; this is for a failure before
	if _, err := blocker.Exec(ctx, "SELECT 1 FROM artifacts LIMIT 1"); err != nil {
		t.Fatal(err)
	}
	waitCtx, cancel := context.WithTimeout(ctx, time.Minute)
	defer cancel()
	done := make(chan error, 2)
	for range 2 {
		go func() { done <- db.Migrate(waitCtx, pool, discard) }()
	}
	for {
		var waiting bool
		if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_stat_activity
			WHERE query LIKE 'DROP INDEX CONCURRENTLY%' AND wait_event_type = 'Lock')`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("a migration ended before the drop waited for the open transaction: %v", err)
		case <-time.After(20 * time.Millisecond):
		}
	}
	// The query the migration's log suggests finds the transaction it waits for.
	var blockerPID int32
	if err := blocker.QueryRow(ctx, "SELECT pg_backend_pid()").Scan(&blockerPID); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, db.NoTxBlockers)
	if err != nil {
		t.Fatal(err)
	}
	var found []int32
	for rows.Next() {
		var pid int32
		var state, query *string
		var start *time.Time
		if err := rows.Scan(&pid, &state, &start, &query); err != nil {
			t.Fatal(err)
		}
		found = append(found, pid)
	}
	if err := rows.Err(); err != nil || !slices.Contains(found, blockerPID) {
		t.Errorf("the suggested query found %v, %v; want the open transaction's session %d", found, err, blockerPID)
	}
	// While the drop waits, reads and writes of artifacts go on.
	for _, q := range []string{
		"SELECT count(*) FROM artifacts WHERE id = (SELECT min(id) FROM artifacts)",
		"UPDATE artifacts SET download_count = download_count + 1 WHERE path = 'f/7'",
		"SELECT count(*) FROM artifacts WHERE blob_digest = (SELECT blob_digest FROM artifacts WHERE path = 'f/9')",
		"INSERT INTO artifacts (repository_id, path, blob_digest, size) SELECT repository_id, 'new', blob_digest, size FROM artifacts WHERE path = 'f/3'",
	} {
		qctx, qcancel := context.WithTimeout(ctx, 2*time.Second)
		start := time.Now()
		_, err := pool.Exec(qctx, q)
		qcancel()
		if err != nil || time.Since(start) > time.Second {
			t.Errorf("%s while the drop waits: %v after %s", q, err, time.Since(start))
		}
	}
	version(ctx, t, pool, 22)
	if err := blocker.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	for range 2 {
		if err := <-done; err != nil {
			t.Fatalf("migrating: %v", err)
		}
	}
	version(ctx, t, pool, latest(t))
	if indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("artifacts_blob_digest still exists after 0023")
	}
	if !indexValid(ctx, t, pool, "artifacts_blob_digest_repository") {
		t.Error("artifacts_blob_digest_repository is gone")
	}

	// Down: the index is built again, valid; and again over an invalid one a failed build left.
	if err := db.MigrateDown(ctx, pool, discard, 22); err != nil {
		t.Fatal(err)
	}
	if !indexValid(ctx, t, pool, "artifacts_blob_digest") {
		t.Fatal("migrating down did not build artifacts_blob_digest again")
	}
	leaveInvalid := func() {
		t.Helper()
		if _, err := pool.Exec(ctx, "DROP INDEX IF EXISTS artifacts_blob_digest"); err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, "CREATE UNIQUE INDEX CONCURRENTLY artifacts_blob_digest ON artifacts (blob_digest)"); err == nil {
			t.Fatal("a unique index on duplicate digests was built")
		}
		if !indexExists(ctx, t, pool, "artifacts_blob_digest") || indexValid(ctx, t, pool, "artifacts_blob_digest") {
			t.Fatal("the failed build left no invalid index")
		}
	}
	// Up over an invalid index (a crash during the drop leaves one): it is dropped.
	leaveInvalid()
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, latest(t))
	if indexExists(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("an invalid artifacts_blob_digest survived 0023")
	}
	// Down over an invalid one: it is replaced by a valid, plain index.
	leaveInvalid()
	if err := db.MigrateDown(ctx, pool, discard, 22); err != nil {
		t.Fatal(err)
	}
	if !indexValid(ctx, t, pool, "artifacts_blob_digest") {
		t.Error("migrating down over an invalid index did not build a valid one")
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, latest(t))
}

func indexExists(ctx context.Context, t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(ctx, "SELECT to_regclass($1) IS NOT NULL", name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// indexValid reports whether the index exists, is valid and is not unique.
func indexValid(ctx context.Context, t *testing.T, pool *pgxpool.Pool, name string) bool {
	t.Helper()
	var ok bool
	if err := pool.QueryRow(ctx, `SELECT EXISTS (SELECT FROM pg_index
		WHERE indexrelid = to_regclass($1) AND indisvalid AND indisready AND NOT indisunique)`, name).Scan(&ok); err != nil {
		t.Fatal(err)
	}
	return ok
}

// latest is the newest migration's version.
func latest(t *testing.T) int {
	t.Helper()
	migs, err := db.Migrations()
	if err != nil {
		t.Fatal(err)
	}
	return len(migs)
}

// TestBlobChecksumIndexesMigration: migration 0024 builds valid indexes on blobs by SHA-1 and MD5, over an invalid
// one a failed build left, and its down drops them.
func TestBlobChecksumIndexesMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"blobs_sha1", "blobs_md5"} {
		if !indexValid(ctx, t, pool, name) {
			t.Errorf("%s is not a valid index", name)
		}
	}
	if err := db.MigrateDown(ctx, pool, discard, 23); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"blobs_sha1", "blobs_md5"} {
		if indexExists(ctx, t, pool, name) {
			t.Errorf("%s survived migrating down", name)
		}
	}
	// An invalid blobs_sha1, as a build that failed part way leaves: two blobs with one SHA-1 fail a unique build.
	if _, err := pool.Exec(ctx, `INSERT INTO blobs (digest, size, sha1) VALUES ($1, 1, $3), ($2, 1, $3)`,
		"sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64), strings.Repeat("a", 40)); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "CREATE UNIQUE INDEX CONCURRENTLY blobs_sha1 ON blobs (sha1)"); err == nil {
		t.Fatal("a unique index on duplicate checksums was built")
	}
	if !indexExists(ctx, t, pool, "blobs_sha1") || indexValid(ctx, t, pool, "blobs_sha1") {
		t.Fatal("the failed build left no invalid index")
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, latest(t))
	if !indexValid(ctx, t, pool, "blobs_sha1") {
		t.Error("migration 0024 kept the invalid blobs_sha1")
	}
	var def string
	if err := pool.QueryRow(ctx, `SELECT pg_get_indexdef('blobs_sha1'::regclass)`).Scan(&def); err != nil ||
		strings.Contains(def, "UNIQUE") || !strings.Contains(def, "WHERE (sha1 IS NOT NULL)") {
		t.Errorf("blobs_sha1 = %q, %v", def, err)
	}
}

// TestArtifactsNameStatisticsMigration: migration 0025 creates statistics on a file's name, as the expression the
// AQL compiler compares name criteria with, and its down drops them.
func TestArtifactsNameStatisticsMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	var exprs string
	if err := pool.QueryRow(ctx, `SELECT pg_get_statisticsobjdef_expressions(oid)::text FROM pg_statistic_ext
		WHERE stxname = 'artifacts_name'`).Scan(&exprs); err != nil || exprs != `{"split_part(path, '/'::text, '-1'::integer)"}` {
		t.Errorf("artifacts_name statistics on %s, %v", exprs, err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 24); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM pg_statistic_ext WHERE stxname = 'artifacts_name'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("artifacts_name after migrating down: %d, %v", n, err)
	}
}

// TestBuildPermissionsMigration: migration 0026 adds the default-builds target with an everyone grant, and stops,
// changing nothing, when a target of that name already exists, until it is renamed.
func TestBuildPermissionsMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 25); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO permission_targets (name, repositories) VALUES ('default-builds', '{libs}')`); err != nil {
		t.Fatal(err)
	}
	err := db.Migrate(ctx, pool, discard)
	if err == nil || !strings.Contains(err.Error(), `a permission target named "default-builds" already exists: rename it`) {
		t.Fatalf("migrate with a default-builds target: %v", err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM information_schema.columns
		WHERE table_name = 'permission_targets' AND column_name = 'builds'`).Scan(&n); err != nil || n != 0 {
		t.Fatalf("builds columns after the failed migration: %d, %v", n, err)
	}
	if _, err := pool.Exec(ctx, `UPDATE permission_targets SET name = 'old-default-builds' WHERE name = 'default-builds'`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	var builds, actions, repos []string
	if err := pool.QueryRow(ctx, `SELECT t.builds, t.repositories, g.actions FROM permission_targets t
		JOIN permission_grants g ON g.target_id = t.id AND g.everyone WHERE t.name = 'default-builds'`).Scan(&builds, &repos,
		&actions); err != nil || len(repos) != 0 || strings.Join(builds, ",") != "**" ||
		strings.Join(actions, ",") != "read,deploy,annotate,delete" {
		t.Errorf("default-builds = %v %v %v, %v", builds, repos, actions, err)
	}
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM permission_grants g JOIN permission_targets t ON t.id = g.target_id
		WHERE t.name = 'old-default-builds'`).Scan(&n); err != nil || n != 0 {
		t.Errorf("grants on the renamed target: %d, %v", n, err)
	}
}
