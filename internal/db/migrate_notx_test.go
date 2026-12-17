// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"errors"
	"testing"
	"testing/fstest"

	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

const spdx = "-- SPDX-License-Identifier: Apache-2.0\n"

func migrationSet(t *testing.T, files map[string]string) []db.Migration {
	t.Helper()
	fsys := fstest.MapFS{}
	for name, body := range files {
		fsys["m/"+name] = &fstest.MapFile{Data: []byte(body)}
	}
	migs, err := db.LoadMigrationsForTest(fsys, "m")
	if err != nil {
		t.Fatal(err)
	}
	return migs
}

// TestMigrationModes: a migration file runs in a transaction, unless its opening comment lines hold
// "-- stashyard:no-transaction": then its statements run one at a time outside one (so CREATE INDEX CONCURRENTLY
// works), and it is recorded only once all of them succeeded. A transactional file that fails leaves nothing behind;
// a non-transactional one leaves what its earlier statements did, and runs again from the start.
func TestMigrationModes(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	base := map[string]string{
		"0001_t.up.sql":   spdx + "CREATE TABLE notx_t (x int, y int);\n",
		"0001_t.down.sql": spdx + "DROP TABLE notx_t;\n",
		"0002_idx.up.sql": spdx + "-- stashyard:no-transaction\n--\n-- Two indexes; one; per statement.\n" +
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_x ON notx_t (x);\n\n" +
			"CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_y\n  ON notx_t (y)   ;\n",
		"0002_idx.down.sql": spdx + "-- stashyard:no-transaction\n" +
			"DROP INDEX CONCURRENTLY IF EXISTS notx_y;\nDROP INDEX CONCURRENTLY IF EXISTS notx_x;\n",
	}
	migs := migrationSet(t, base)
	if migs[0].UpNoTx || migs[0].DownNoTx || !migs[1].UpNoTx || !migs[1].DownNoTx {
		t.Fatalf("modes = %+v", migs)
	}
	if err := db.MigrateForTest(ctx, pool, discard, migs); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, 2)
	if !indexExists(ctx, t, pool, "notx_x") || !indexExists(ctx, t, pool, "notx_y") {
		t.Fatal("the non-transactional migration did not build both indexes")
	}
	if err := db.MigrateDownForTest(ctx, pool, discard, migs, 1); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, 1)
	if indexExists(ctx, t, pool, "notx_x") || indexExists(ctx, t, pool, "notx_y") {
		t.Fatal("migrating down left an index")
	}

	// The marker counts only among the opening comment lines: here the file runs in a transaction, which refuses
	// CONCURRENTLY.
	late := map[string]string{}
	for k, v := range base {
		late[k] = v
	}
	late["0002_idx.up.sql"] = spdx + "SELECT 1;\n-- stashyard:no-transaction\nCREATE INDEX CONCURRENTLY notx_x ON notx_t (x);\n"
	err := db.MigrateForTest(ctx, pool, discard, migrationSet(t, late))
	var pgErr *pgconn.PgError
	if !errors.As(err, &pgErr) || pgErr.Code != "25001" { // active_sql_transaction
		t.Fatalf("CONCURRENTLY in a transactional file: %v", err)
	}
	version(ctx, t, pool, 1)

	// A non-transactional file that fails part way keeps what it did, is not recorded, and runs again from the
	// start once fixed.
	failing := map[string]string{}
	for k, v := range base {
		failing[k] = v
	}
	failing["0002_idx.up.sql"] = spdx + "-- stashyard:no-transaction\n" +
		"CREATE INDEX CONCURRENTLY IF NOT EXISTS notx_x ON notx_t (x);\nSELECT 1/0;\n"
	if err := db.MigrateForTest(ctx, pool, discard, migrationSet(t, failing)); err == nil {
		t.Fatal("a failing statement did not fail the migration")
	}
	version(ctx, t, pool, 1)
	if !indexExists(ctx, t, pool, "notx_x") {
		t.Fatal("the statement before the failing one was undone")
	}
	if err := db.MigrateForTest(ctx, pool, discard, migs); err != nil {
		t.Fatal(err)
	}
	version(ctx, t, pool, 2)

	// A transactional file that fails leaves nothing behind.
	tx := map[string]string{}
	for k, v := range base {
		tx[k] = v
	}
	tx["0003_tx.up.sql"] = spdx + "CREATE INDEX notx_both ON notx_t (x, y);\nSELECT 1/0;\n"
	tx["0003_tx.down.sql"] = spdx + "DROP INDEX notx_both;\n"
	if err := db.MigrateForTest(ctx, pool, discard, migrationSet(t, tx)); err == nil {
		t.Fatal("a failing statement did not fail the migration")
	}
	version(ctx, t, pool, 2)
	if indexExists(ctx, t, pool, "notx_both") {
		t.Fatal("a failed transactional migration left its index")
	}
}

func version(ctx context.Context, t *testing.T, pool *pgxpool.Pool, want int) {
	t.Helper()
	if v, err := db.SchemaVersion(ctx, pool); err != nil || v != want {
		t.Fatalf("schema version = %d, %v; want %d", v, err, want)
	}
}
