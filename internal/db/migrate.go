// SPDX-License-Identifier: Apache-2.0

package db

import (
	"context"
	"embed"
	"fmt"
	"io/fs"
	"log/slog"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"
)

//go:embed migrations/*.sql
var migrationFS embed.FS

var migrationName = regexp.MustCompile(`^(\d{4})_([a-z0-9_]+)\.(up|down)\.sql$`)

// noTransaction marks a migration file that runs outside a transaction: a line of its own among the comment lines
// that open the file. Some statements cannot run in a transaction (CREATE INDEX CONCURRENTLY, DROP INDEX
// CONCURRENTLY), and those are the ones that take no lock blocking reads and writes of a large table. Such a file
//
//   - still runs while the migration advisory lock is held, so no other node migrates meanwhile;
//   - runs its statements one at a time, each on its own (several sent at once would run in one implicit
//     transaction). Statements are split at a semicolon that ends a line, so none may hold one at a line's end
//     otherwise (no functions, no DO blocks);
//   - is recorded in schema_migrations (or, going down, removed from it) only after every statement succeeded;
//   - must therefore be safe to run again from the start after failing part way, or after a crash between its last
//     statement and the record: write IF EXISTS / IF NOT EXISTS, and drop an index CREATE INDEX CONCURRENTLY may
//     have left invalid before building it again.
const noTransaction = "-- stashyard:no-transaction"

// Migration is one numbered schema change.
type Migration struct {
	Version int
	Name    string
	Up      string
	Down    string
	// UpNoTx and DownNoTx mark the files that run outside a transaction (noTransaction).
	UpNoTx, DownNoTx bool
}

// Migrations returns the embedded migrations in version order.
func Migrations() ([]Migration, error) {
	return loadMigrations(migrationFS, "migrations")
}

func loadMigrations(fsys fs.FS, dir string) ([]Migration, error) {
	entries, err := fs.ReadDir(fsys, dir)
	if err != nil {
		return nil, err
	}
	byVersion := map[int]*Migration{}
	for _, e := range entries {
		m := migrationName.FindStringSubmatch(e.Name())
		if m == nil {
			return nil, fmt.Errorf("migration file %q does not match NNNN_name.(up|down).sql", e.Name())
		}
		v, _ := strconv.Atoi(m[1])
		body, err := fs.ReadFile(fsys, dir+"/"+e.Name())
		if err != nil {
			return nil, err
		}
		mig := byVersion[v]
		if mig == nil {
			mig = &Migration{Version: v, Name: m[2]}
			byVersion[v] = mig
		} else if mig.Name != m[2] {
			return nil, fmt.Errorf("migration %04d has two names: %q and %q", v, mig.Name, m[2])
		}
		if m[3] == "up" {
			mig.Up, mig.UpNoTx = string(body), isNoTransaction(string(body))
		} else {
			mig.Down, mig.DownNoTx = string(body), isNoTransaction(string(body))
		}
	}
	out := make([]Migration, 0, len(byVersion))
	for _, m := range byVersion {
		if m.Up == "" || m.Down == "" {
			return nil, fmt.Errorf("migration %04d_%s needs both an up and a down file", m.Version, m.Name)
		}
		out = append(out, *m)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i, m := range out {
		if m.Version != i+1 {
			return nil, fmt.Errorf("migrations must be numbered 1..n without gaps; found %04d at position %d", m.Version, i+1)
		}
	}
	return out, nil
}

// isNoTransaction reports whether a migration file's opening comment lines include the noTransaction line.
func isNoTransaction(body string) bool {
	for line := range strings.Lines(body) {
		line = strings.TrimSpace(line)
		if line == noTransaction {
			return true
		}
		if line != "" && !strings.HasPrefix(line, "--") {
			return false
		}
	}
	return false
}

// statementEnd is a semicolon that ends a line: where a noTransaction file is split into statements.
var statementEnd = regexp.MustCompile(`(?m);[ \t]*$`)

// statements splits a noTransaction file into its statements, without comment lines or empty ones.
func statements(body string) []string {
	var out []string
	for _, part := range statementEnd.Split(body, -1) {
		var b strings.Builder
		for line := range strings.Lines(part) {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "--") {
				b.WriteString(line)
			}
		}
		if st := strings.TrimSpace(b.String()); st != "" {
			out = append(out, st)
		}
	}
	return out
}

// apply runs one migration file and then record (inserting or deleting its schema_migrations row): both in one
// transaction, or, for a noTransaction file, each statement on its own and record after all of them.
func apply(ctx context.Context, conn *pgxpool.Conn, body string, noTx bool, record string, version int, args ...any) error {
	if !noTx {
		return pgx.BeginFunc(ctx, conn, func(tx pgx.Tx) error {
			if _, err := tx.Exec(ctx, body); err != nil {
				return err
			}
			_, err := tx.Exec(ctx, record, append([]any{version}, args...)...)
			return err
		})
	}
	for _, st := range statements(body) {
		if _, err := conn.Exec(ctx, st); err != nil {
			return err
		}
	}
	_, err := conn.Exec(ctx, record, append([]any{version}, args...)...)
	return err
}

// logNoTx says, before a noTransaction migration runs, that it may wait, and how to see for what: CREATE and DROP
// INDEX CONCURRENTLY wait, without a timeout, for the transactions using the table, so a long one (a report, a
// pg_dump, an idle session left in a transaction) holds up the start of the node without blocking anything else.
func logNoTx(log *slog.Logger, doing string, m Migration) {
	log.Info(doing+" migration outside a transaction; it waits for the transactions using its tables to finish. "+
		"If it does not finish, find them with: "+noTxBlockers, "version", m.Version, "name", m.Name)
}

// noTxBlockers lists the sessions a waiting CONCURRENTLY statement waits for.
const noTxBlockers = "SELECT pid, state, xact_start, query FROM pg_stat_activity WHERE pid = ANY " +
	"(SELECT unnest(pg_blocking_pids(pid)) FROM pg_stat_activity WHERE query ~ 'CONCURRENTLY')"

var migrateLockKey = LockKey("stashyard", "migrate")

// migrateLockPoll is how often a node waiting for the migration lock tries it again.
var migrateLockPoll = 250 * time.Millisecond

// withMigrateLock runs fn holding the migration lock. A node that finds it taken tries again every migrateLockPoll
// rather than waiting in pg_advisory_lock: CREATE INDEX CONCURRENTLY waits for every transaction whose snapshot is
// older than its own, and a session waiting in pg_advisory_lock is one, for as long as it waits; the build would
// wait for the waiter, which waits for the build's lock, and PostgreSQL would cancel one of them as a deadlock. Each
// try is a statement of its own, whose snapshot ends with it.
func withMigrateLock(ctx context.Context, pool *pgxpool.Pool, fn func(ctx context.Context, conn *pgxpool.Conn) error) error {
	for {
		got, err := TryLock(ctx, pool, migrateLockKey, fn)
		if err != nil || got {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(migrateLockPoll):
		}
	}
}

const createVersionTable = `CREATE TABLE IF NOT EXISTS schema_migrations (
	version    int PRIMARY KEY,
	name       text NOT NULL,
	applied_at timestamptz NOT NULL DEFAULT now()
)`

// Migrate applies every pending migration, each in its own transaction (or none, see noTransaction), while holding an advisory lock so nodes
// starting together during a rolling upgrade cannot race. A database that is already ahead of this binary (a
// newer release ran) is left alone: migrations are expand/contract, so the previous release keeps working.
func Migrate(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger) error {
	migs, err := Migrations()
	if err != nil {
		return err
	}
	return migrate(ctx, pool, log, migs)
}

func migrate(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, migs []Migration) error {
	return withMigrateLock(ctx, pool, func(ctx context.Context, conn *pgxpool.Conn) error {
		if _, err := conn.Exec(ctx, createVersionTable); err != nil {
			return fmt.Errorf("create schema_migrations: %w", err)
		}
		current, err := currentVersion(ctx, conn)
		if err != nil {
			return err
		}
		latest := len(migs)
		if current > latest {
			log.Warn("database schema is newer than this binary; continuing", "schema", current, "binary", latest)
			return nil
		}
		for _, m := range migs[current:] {
			if m.UpNoTx {
				logNoTx(log, "applying", m)
			}
			err := apply(ctx, conn, m.Up, m.UpNoTx,
				"INSERT INTO schema_migrations (version, name) VALUES ($1, $2) ON CONFLICT (version) DO NOTHING",
				m.Version, m.Name)
			if err != nil {
				return fmt.Errorf("migration %04d_%s: %w", m.Version, m.Name, err)
			}
			log.Info("applied migration", "version", m.Version, "name", m.Name)
		}
		return nil
	})
}

// MigrateDown reverts migrations until the schema is at version target (0 reverts everything). It is for tests and
// for operators rolling back a release by hand, with the other nodes stopped: a noTransaction file that builds an
// index CONCURRENTLY waits for every transaction with an older snapshot, and the nodes of a release from before
// withMigrateLock wait for the migration lock in one (PostgreSQL then cancels one of the two as a deadlock).
func MigrateDown(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, target int) error {
	migs, err := Migrations()
	if err != nil {
		return err
	}
	return migrateDown(ctx, pool, log, migs, target)
}

func migrateDown(ctx context.Context, pool *pgxpool.Pool, log *slog.Logger, migs []Migration, target int) error {
	return withMigrateLock(ctx, pool, func(ctx context.Context, conn *pgxpool.Conn) error {
		if _, err := conn.Exec(ctx, createVersionTable); err != nil {
			return err
		}
		current, err := currentVersion(ctx, conn)
		if err != nil {
			return err
		}
		if current > len(migs) {
			return fmt.Errorf("database schema %d is newer than this binary (%d); use the newer binary to migrate down", current, len(migs))
		}
		for v := current; v > target; v-- {
			m := migs[v-1]
			if m.DownNoTx {
				logNoTx(log, "reverting", m)
			}
			err := apply(ctx, conn, m.Down, m.DownNoTx, "DELETE FROM schema_migrations WHERE version = $1", m.Version)
			if err != nil {
				return fmt.Errorf("revert migration %04d_%s: %w", m.Version, m.Name, err)
			}
			log.Info("reverted migration", "version", m.Version, "name", m.Name)
		}
		return nil
	})
}

// SchemaVersion returns the highest applied migration version, or 0.
func SchemaVersion(ctx context.Context, pool *pgxpool.Pool) (int, error) {
	conn, err := pool.Acquire(ctx)
	if err != nil {
		return 0, err
	}
	defer conn.Release()
	return currentVersion(ctx, conn)
}

func currentVersion(ctx context.Context, conn *pgxpool.Conn) (int, error) {
	var exists bool
	if err := conn.QueryRow(ctx, "SELECT to_regclass('schema_migrations') IS NOT NULL").Scan(&exists); err != nil {
		return 0, err
	}
	if !exists {
		return 0, nil
	}
	var v int
	err := conn.QueryRow(ctx, "SELECT coalesce(max(version), 0) FROM schema_migrations").Scan(&v)
	return v, err
}
