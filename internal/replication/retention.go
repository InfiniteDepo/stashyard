// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"time"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// pruneBatch bounds the rows one retention statement looks at, so each stays a short transaction.
const pruneBatch = 10000

// PruneResult counts what Prune deleted.
type PruneResult struct {
	// Read are rows every peer they name had read.
	Read int64 `json:"read"`
	// Expired are rows older than the retention, deleted although a peer had not read them; those peers' cursors
	// have expired and they resync.
	Expired int64 `json:"expired"`
}

// Prune applies feed retention: it deletes the sequenced rows that every peer they name (and that exists) has read,
// and the sequenced rows older than the retention, whether read or not. For each peer that had not read a row
// deleted by age, it records the row's seq as the peer's expired_seq for the repository: a feed request below it
// is refused with cursor_expired, so the peer resyncs instead of skipping changes. Rows are never deleted before
// they have a seq. It also forgets the cursors of repositories that are gone and have no rows left.
func (s *Service) Prune(ctx context.Context) (PruneResult, error) {
	var res PruneResult
	for {
		var n int64
		err := s.pool.QueryRow(ctx, `WITH d AS (
				DELETE FROM replication_feed WHERE id IN (
					SELECT id FROM replication_feed WHERE seq IS NOT NULL
					  AND created_at < now() - make_interval(secs => $1) ORDER BY created_at LIMIT $2)
				RETURNING seq, repository_uid, peers
			), missed AS (
				SELECT p.id AS peer_id, d.repository_uid, max(d.seq) AS seq
				FROM d CROSS JOIN LATERAL unnest(d.peers) AS pn(name)
				JOIN replication_peers p ON p.name = pn.name
				LEFT JOIN replication_peer_cursors c ON c.peer_id = p.id AND c.repository_uid = d.repository_uid
				WHERE coalesce(c.acked_seq, 0) < d.seq
				GROUP BY p.id, d.repository_uid
			), x AS (
				INSERT INTO replication_peer_cursors (peer_id, repository_uid, expired_seq)
				SELECT peer_id, repository_uid, seq FROM missed
				ON CONFLICT (peer_id, repository_uid) DO UPDATE
					SET expired_seq = greatest(replication_peer_cursors.expired_seq, excluded.expired_seq), updated_at = now()
			)
			SELECT count(*) FROM d`, s.opts.Retention.Seconds(), pruneBatch).Scan(&n)
		if err != nil {
			return res, err
		}
		res.Expired += n
		if n < pruneBatch {
			break
		}
	}
	metrics.ReplicationPruned.WithLabelValues("expired").Add(float64(res.Expired))

	// Rows every peer has read, by ranges of seq: rows a peer has not read yet stay, and are looked at again by the
	// next run.
	var top int64
	if err := s.pool.QueryRow(ctx, "SELECT last_seq FROM replication_feed_state").Scan(&top); err != nil {
		return res, err
	}
	var from int64
	if err := s.pool.QueryRow(ctx, "SELECT coalesce(min(seq), 1) - 1 FROM replication_feed WHERE seq IS NOT NULL").
		Scan(&from); err != nil {
		return res, err
	}
	for from < top {
		to := min(from+pruneBatch, top)
		tag, err := s.pool.Exec(ctx, `DELETE FROM replication_feed f WHERE f.seq > $1 AND f.seq <= $2
			AND NOT EXISTS (
				SELECT 1 FROM unnest(f.peers) AS pn(name)
				JOIN replication_peers p ON p.name = pn.name
				LEFT JOIN replication_peer_cursors c ON c.peer_id = p.id AND c.repository_uid = f.repository_uid
				WHERE coalesce(c.acked_seq, 0) < f.seq)`, from, to)
		if err != nil {
			return res, err
		}
		res.Read += tag.RowsAffected()
		from = to
	}
	metrics.ReplicationPruned.WithLabelValues("read").Add(float64(res.Read))

	_, err := s.pool.Exec(ctx, `DELETE FROM replication_peer_cursors c
		WHERE NOT EXISTS (SELECT 1 FROM repositories r WHERE r.uid = c.repository_uid)
		  AND NOT EXISTS (SELECT 1 FROM replication_feed f WHERE f.repository_uid = c.repository_uid)
		  AND c.updated_at < now() - make_interval(secs => $1)`, s.opts.Retention.Seconds())
	return res, err
}

// FeedStats describes the feed at this site.
type FeedStats struct {
	FeedID string `json:"feedId"`
	Epoch  int64  `json:"epoch"`
	// Head is the last seq handed out.
	Head int64 `json:"head"`
	// Retained counts the rows kept: sequenced, and waiting for the sequencer (Unsequenced).
	Retained    int64 `json:"retained"`
	Unsequenced int64 `json:"unsequenced"`
	// Oldest is when the oldest row kept was written.
	Oldest *time.Time `json:"oldest,omitempty"`
	// OldestUnsequenced is when the oldest row without a seq was written: it should be seconds ago at most.
	OldestUnsequenced *time.Time `json:"oldestUnsequenced,omitempty"`
	// Retention is how long rows a peer has not read are kept.
	Retention string `json:"retention"`
}

// Stats reads the feed's state and size.
func (s *Service) Stats(ctx context.Context) (FeedStats, error) {
	var st FeedStats
	err := s.pool.QueryRow(ctx, `SELECT st.feed_id::text, st.epoch, st.last_seq, count(f.id), count(f.id) FILTER (WHERE f.seq IS NULL),
			min(f.created_at), min(f.created_at) FILTER (WHERE f.seq IS NULL)
		FROM replication_feed_state st LEFT JOIN replication_feed f ON true
		GROUP BY st.feed_id, st.epoch, st.last_seq`).
		Scan(&st.FeedID, &st.Epoch, &st.Head, &st.Retained, &st.Unsequenced, &st.Oldest, &st.OldestUnsequenced)
	st.Retention = s.opts.Retention.String()
	return st, err
}
