// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// pruneBatch bounds the rows one retention statement looks at, so each stays a short transaction.
const pruneBatch = 10000

// PruneResult counts what Prune deleted.
type PruneResult struct {
	// Read are rows every cursor of their repository had read (or of a repository no peer has a cursor in).
	Read int64 `json:"read"`
	// Expired are rows older than the retention, deleted although a peer had not read them: that peer resyncs.
	Expired int64 `json:"expired"`
}

// Prune applies feed retention, one repository at a time, in short transactions:
//
//   - Rows every cursor of their repository has read go. A peer reads a repository's feed only from a cursor,
//     which it gets by starting a snapshot while the repository grants it and loses when the grant ends, so the
//     cursors are exactly the peers that still need rows: a peer granted the repository without a cursor starts
//     from a snapshot, and needs none of the rows before it. A repository nobody has a cursor in keeps no rows.
//   - Rows older than the retention go, read or not.
//
// Either way, the cursors of the repository get floor_seq raised to the highest seq deleted, in the same
// transaction: a feed request below it is refused with cursor_expired, so a peer resyncs instead of skipping
// changes. Rows are never deleted before they have a seq. Cursors of repositories that are gone and have no rows
// left are forgotten.
func (s *Service) Prune(ctx context.Context) (PruneResult, error) {
	var res PruneResult
	uids, err := s.feedRepositories(ctx)
	if err != nil {
		return res, err
	}
	for _, uid := range uids {
		// The lowest cursor of the repository, or the head if it has none. A cursor created after this read starts
		// at the head of its time, and cursors only move up, so the bound stays safe while the rows are deleted.
		// The rows go in seq order through the index on (repository_uid, seq), each batch from the lowest kept.
		var bound int64
		if err := s.pool.QueryRow(ctx, `SELECT coalesce(
				(SELECT min(c.acked_seq) FROM replication_peer_cursors c WHERE c.repository_uid = $1),
				(SELECT last_seq FROM replication_feed_state))`, uid).Scan(&bound); err != nil {
			return res, err
		}
		n, err := s.pruneRepository(ctx, uid, bound)
		res.Read += n
		if err != nil {
			return res, err
		}
	}
	n, err := s.pruneExpired(ctx)
	res.Expired += n
	if err != nil {
		return res, err
	}
	metrics.ReplicationPruned.WithLabelValues("read").Add(float64(res.Read))
	metrics.ReplicationPruned.WithLabelValues("expired").Add(float64(res.Expired))
	if res.Expired > 0 {
		s.log.Warn("replication feed retention deleted rows a peer had not read; those peers resync from a snapshot",
			"rows", res.Expired, "retention", s.opts.Retention)
	}
	_, err = s.pool.Exec(ctx, `DELETE FROM replication_peer_cursors c
		WHERE NOT EXISTS (SELECT 1 FROM repositories r WHERE r.uid = c.repository_uid)
		  AND NOT EXISTS (SELECT 1 FROM replication_feed f WHERE f.repository_uid = c.repository_uid AND f.seq IS NOT NULL)
		  AND c.updated_at < now() - make_interval(secs => $1)`, s.opts.Retention.Seconds())
	return res, err
}

// feedRepositories lists the repositories with sequenced rows in the feed, skipping through the index on
// (repository_uid, seq) rather than reading the rows.
func (s *Service) feedRepositories(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `WITH RECURSIVE u(uid) AS (
			(SELECT repository_uid FROM replication_feed WHERE seq IS NOT NULL ORDER BY repository_uid LIMIT 1)
			UNION ALL
			SELECT (SELECT f.repository_uid FROM replication_feed f WHERE f.seq IS NOT NULL AND f.repository_uid > u.uid
				ORDER BY f.repository_uid LIMIT 1) FROM u WHERE u.uid IS NOT NULL)
		SELECT uid::text FROM u WHERE uid IS NOT NULL`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// pruneRepository deletes the sequenced rows of one repository up to seq bound, in batches, raising its cursors'
// floor_seq to the highest seq deleted in each batch's transaction. It returns how many rows it deleted.
func (s *Service) pruneRepository(ctx context.Context, uid string, bound int64) (int64, error) {
	var total int64
	for {
		var n int64
		err := s.pool.QueryRow(ctx, `WITH d AS (
				DELETE FROM replication_feed WHERE id IN (
					SELECT f.id FROM replication_feed f WHERE f.repository_uid = $1 AND f.seq IS NOT NULL AND f.seq <= $3
					ORDER BY f.seq LIMIT $2)
				RETURNING seq
			), raise AS (
				UPDATE replication_peer_cursors SET floor_seq = (SELECT max(seq) FROM d), updated_at = now()
				WHERE repository_uid = $1 AND floor_seq < (SELECT max(seq) FROM d)
			)
			SELECT count(*) FROM d`, uid, pruneBatch, bound).Scan(&n)
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}

// pruneExpired deletes the sequenced rows older than the retention, oldest first through the index on created_at,
// in batches, raising the floor_seq of each repository's cursors to the highest seq deleted from it in each batch's
// transaction. It returns how many rows it deleted.
func (s *Service) pruneExpired(ctx context.Context) (int64, error) {
	var total int64
	for {
		var n int64
		err := s.pool.QueryRow(ctx, `WITH d AS (
				DELETE FROM replication_feed WHERE id IN (
					SELECT f.id FROM replication_feed f
					WHERE f.seq IS NOT NULL AND f.created_at < now() - make_interval(secs => $2::float8)
					ORDER BY f.created_at LIMIT $1)
				RETURNING repository_uid, seq
			), raise AS (
				UPDATE replication_peer_cursors c SET floor_seq = m.top, updated_at = now()
				FROM (SELECT repository_uid, max(seq) AS top FROM d GROUP BY repository_uid) m
				WHERE c.repository_uid = m.repository_uid AND c.floor_seq < m.top
			)
			SELECT count(*) FROM d`, pruneBatch, s.opts.Retention.Seconds()).Scan(&n)
		total += n
		if err != nil || n < pruneBatch {
			return total, err
		}
	}
}

// FeedStats describes the feed at this site.
type FeedStats struct {
	FeedID string `json:"feedId"`
	Epoch  int64  `json:"epoch"`
	// Head is the last seq handed out.
	Head int64 `json:"head"`
	// Retained estimates the rows kept, sequenced and waiting for the sequencer (Unsequenced, counted exactly).
	Retained    int64 `json:"retained"`
	Unsequenced int64 `json:"unsequenced"`
	// Oldest is when the oldest row kept was written.
	Oldest *time.Time `json:"oldest,omitempty"`
	// OldestUnsequenced is when the oldest row without a seq was written: it should be seconds ago at most.
	OldestUnsequenced *time.Time `json:"oldestUnsequenced,omitempty"`
	// Retention is how long rows a peer has not read are kept.
	Retention string `json:"retention"`
}

// Stats reads the feed's state and size. Counting the rows would read the whole feed, so Retained is the
// planner's estimate (from the table statistics VACUUM and ANALYZE keep); the rest is read through indexes.
func (s *Service) Stats(ctx context.Context) (FeedStats, error) {
	var st FeedStats
	err := s.pool.QueryRow(ctx, `SELECT st.feed_id::text, st.epoch, st.last_seq, `+feedSizeColumns+`
		FROM replication_feed_state st`).
		Scan(&st.FeedID, &st.Epoch, &st.Head, &st.Retained, &st.Unsequenced, &st.Oldest, &st.OldestUnsequenced)
	st.Retained = max(st.Retained, st.Unsequenced)
	st.Retention = s.opts.Retention.String()
	return st, err
}

// feedSizeColumns read the feed's size without reading the feed: the estimated row count, the rows waiting for the
// sequencer (few, through their partial index), when the oldest row was written and when the oldest unsequenced
// one was. The metrics collector reads the same.
const feedSizeColumns = `greatest((SELECT reltuples FROM pg_class WHERE oid = 'replication_feed'::regclass), 0)::bigint,
	(SELECT count(*) FROM replication_feed WHERE seq IS NULL),
	least((SELECT min(created_at) FROM replication_feed WHERE seq IS NOT NULL),
		(SELECT created_at FROM replication_feed WHERE seq IS NULL ORDER BY id LIMIT 1)),
	(SELECT created_at FROM replication_feed WHERE seq IS NULL ORDER BY id LIMIT 1)`
