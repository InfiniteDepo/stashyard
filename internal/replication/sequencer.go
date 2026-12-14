// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// sequencerLock is held by the node that runs the sequencer.
var sequencerLock = db.LockKey("replication-sequencer")

// sequenceBatch bounds the rows one stamping transaction numbers.
const sequenceBatch = 5000

// errGap would mean two stampers handed out the same numbers; the counter row's lock rules it out.
var errGap = errors.New("replication: the sequencer's numbers do not follow on from the last seq")

// Sequence stamps every feed row visible now that has no seq yet, in batches, and returns how many it stamped.
//
// Each batch locks the feed's counter row first, so stampers run one after another even without the sequencer's
// advisory lock, and each sees the rows and the counter the previous one committed. A batch numbers the rows
// without a seq in id order, from one after the counter, and moves the counter to the last number in the same
// transaction: the seqs handed out have no gaps, and a reader sees a batch's numbers all at once or not at all.
//
// A row whose transaction commits after a batch has run (one that inserted it first and committed late) is not
// visible to that batch; the next batch gives it a seq above every seq handed out before it. So seq follows the
// order rows become visible, and a reader that has read up to some seq never finds a new row below it. Within one
// batch, rows are numbered in id order; rows of the same artifact are written under its row lock, so their id order
// is their commit order.
func (s *Service) Sequence(ctx context.Context, q db.Conn) (int, error) {
	total := 0
	for {
		n, err := s.sequenceBatch(ctx, q)
		total += n
		if err != nil || n < sequenceBatch {
			return total, err
		}
	}
}

func (s *Service) sequenceBatch(ctx context.Context, q db.Conn) (int, error) {
	var n int64
	err := db.Tx(ctx, q, func(tx pgx.Tx) error {
		n = 0
		var last int64
		if err := tx.QueryRow(ctx, "SELECT last_seq FROM replication_feed_state FOR UPDATE").Scan(&last); err != nil {
			return err
		}
		// A new statement: it sees every stamp committed before the lock above was granted.
		var top int64
		if err := tx.QueryRow(ctx, `WITH c AS (
				SELECT id, row_number() OVER (ORDER BY id) AS n
				FROM (SELECT id FROM replication_feed WHERE seq IS NULL ORDER BY id LIMIT $2) x
			), u AS (
				UPDATE replication_feed f SET seq = $1 + c.n, sequenced_at = now() FROM c WHERE f.id = c.id
				RETURNING f.seq
			)
			SELECT count(*), coalesce(max(seq), $1) FROM u`, last, sequenceBatch).Scan(&n, &top); err != nil {
			return err
		}
		if n == 0 {
			return nil
		}
		if top != last+n {
			return fmt.Errorf("%w: %d rows numbered %d..%d", errGap, n, last+1, top)
		}
		_, err := tx.Exec(ctx, "UPDATE replication_feed_state SET last_seq = $1", top)
		return err
	})
	if err != nil {
		return 0, err
	}
	if n > 0 {
		metrics.ReplicationSequenced.Add(float64(n))
	}
	return int(n), nil
}

// Leading reports whether this node runs the sequencer now.
func (s *Service) Leading() bool { return s.leading.Load() }

// RunSequencer runs the sequencer whenever this node holds the cluster-wide sequencer lock, until ctx ends. Every
// node calls it; one holds the lock at a time, and another takes over when it stops or loses its database session.
func (s *Service) RunSequencer(ctx context.Context) {
	for ctx.Err() == nil {
		acquired, err := db.TryLock(ctx, s.pool, sequencerLock, func(ctx context.Context, conn *pgxpool.Conn) error {
			s.leading.Store(true)
			defer s.leading.Store(false)
			s.log.Info("running the replication feed sequencer on this node")
			return s.lead(ctx, conn)
		})
		if err != nil && ctx.Err() == nil {
			s.log.Warn("replication sequencer", "err", err)
		}
		wait := s.opts.LeaderRetry
		if acquired && err == nil {
			wait = 0
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(wait):
		}
	}
}

// lead stamps rows on the lock's connection until ctx ends or the connection fails. Its transactions are fenced by
// the lock: they commit only while this node's session still holds it.
func (s *Service) lead(ctx context.Context, conn *pgxpool.Conn) error {
	for {
		if _, err := s.Sequence(ctx, conn); err != nil {
			if ctx.Err() != nil {
				return nil
			}
			return err
		}
		select {
		case <-ctx.Done():
			return nil
		case <-s.wake:
		case <-time.After(s.opts.Poll):
		}
	}
}
