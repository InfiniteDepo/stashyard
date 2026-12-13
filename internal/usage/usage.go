// SPDX-License-Identifier: Apache-2.0

// Package usage keeps the storage usage of each repository (docs/how-to/storage-quotas.md). Database triggers
// record every change of artifacts and trash as a row of repository_usage_delta, in the transaction that makes the
// change and without a lock another change would wait for. Fold adds the deltas to repository_usage, one row per
// repository; a repository's usage is that row plus the deltas not folded yet.
package usage

import (
	"context"
	"log/slog"
	"math/rand/v2"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
)

// Usage is what a repository holds.
type Usage struct {
	Artifacts  int64
	Bytes      int64
	TrashItems int64
	TrashBytes int64
}

// Pending is a query of the deltas not folded yet, summed per repository, to join on repository_id.
const Pending = `SELECT repository_id, sum(artifacts) AS artifacts, sum(bytes) AS bytes, sum(trash_items) AS trash_items,
	sum(trash_bytes) AS trash_bytes FROM repository_usage_delta GROUP BY repository_id`

// Querier runs queries: a pool, a connection or a transaction.
type Querier interface {
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// Of returns a repository's usage, and whether it last went over a soft limit, as of the start of the query: one
// statement reads the folded row and the pending deltas, so a fold committing meanwhile is not counted twice.
func Of(ctx context.Context, q Querier, repoID int64) (Usage, bool, error) {
	var (
		u    Usage
		soft bool
	)
	err := q.QueryRow(ctx, `SELECT u.artifacts + coalesce(sum(d.artifacts), 0), u.bytes + coalesce(sum(d.bytes), 0),
			u.trash_items + coalesce(sum(d.trash_items), 0), u.trash_bytes + coalesce(sum(d.trash_bytes), 0),
			u.soft_exceeded
		FROM repository_usage u LEFT JOIN repository_usage_delta d ON d.repository_id = u.repository_id
		WHERE u.repository_id = $1 GROUP BY u.repository_id`, repoID).
		Scan(&u.Artifacts, &u.Bytes, &u.TrashItems, &u.TrashBytes, &soft)
	return u, soft, err
}

// foldBatch bounds the deltas one fold moves, so a fold after a long pause stays a short transaction.
const foldBatch = 50000

// Fold adds pending deltas to repository_usage and deletes them, returning how many it folded. One node folds at a
// time (an advisory lock); the others return 0 at once. Deltas of deleted repositories are dropped.
func Fold(ctx context.Context, pool *pgxpool.Pool) (int64, error) {
	var n int64
	err := pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		var locked bool
		if err := tx.QueryRow(ctx, "SELECT pg_try_advisory_xact_lock($1)", db.LockKey("usage-fold")).Scan(&locked); err != nil || !locked {
			return err
		}
		// The DELETE sees only committed deltas, and the UPDATE adds exactly those: a reader sees either the
		// deltas or their sum in the folded row, never both, since both change in this one transaction.
		return tx.QueryRow(ctx, `WITH d AS (
				DELETE FROM repository_usage_delta WHERE id IN (SELECT id FROM repository_usage_delta ORDER BY id LIMIT $1)
				RETURNING *
			), s AS (
				SELECT repository_id, sum(artifacts) AS artifacts, sum(bytes) AS bytes, sum(trash_items) AS trash_items,
					sum(trash_bytes) AS trash_bytes FROM d GROUP BY repository_id
			), u AS (
				UPDATE repository_usage u SET artifacts = u.artifacts + s.artifacts, bytes = u.bytes + s.bytes,
					trash_items = u.trash_items + s.trash_items, trash_bytes = u.trash_bytes + s.trash_bytes
				FROM s WHERE u.repository_id = s.repository_id
			)
			SELECT count(*) FROM d`, foldBatch).Scan(&n)
	})
	return n, err
}

// Run folds deltas about every interval until ctx ends. Every node runs it; the advisory lock in Fold makes the
// nodes take turns.
func Run(ctx context.Context, pool *pgxpool.Pool, every time.Duration, log *slog.Logger) {
	for {
		wait := every + time.Duration(rand.Int64N(int64(every/5)+1)) //nolint:gosec // G404: jitter, not security
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
		for {
			n, err := Fold(ctx, pool)
			if err != nil {
				if ctx.Err() == nil {
					log.Warn("fold repository usage", "err", err)
				}
				break
			}
			if n < foldBatch {
				break
			}
		}
	}
}
