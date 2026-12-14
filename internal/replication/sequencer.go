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
		if s.stamped != nil {
			s.stamped(ctx, tx)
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
// the lock: they commit only while this node's session still holds it. It first checks that the feed runs on the
// database server it ran on before: taking the lead follows a start, and every failover (the lock is lost with the
// session).
func (s *Service) lead(ctx context.Context, conn *pgxpool.Conn) error {
	if err := s.CheckIdentity(ctx, conn); err != nil {
		return err
	}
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

// serverIdentity is the PostgreSQL server and database the feed runs on. A nil part could not be read.
type serverIdentity struct {
	System, Timeline, Database *int64
}

// readIdentity reads the server's identity. Each part is read in its own statement, outside any transaction, so a
// function the role may not call (pg_control_system() is restricted on some managed services) costs only that part.
func readIdentity(ctx context.Context, q db.Conn) (id serverIdentity, complete bool) {
	part := func(query string) *int64 {
		var v int64
		if err := q.QueryRow(ctx, query).Scan(&v); err != nil {
			return nil
		}
		return &v
	}
	id.System = part("SELECT system_identifier FROM pg_control_system()")
	// The timeline of the WAL being written now: it changes when a standby is promoted or a backup is restored to a
	// point in time, at once (the last checkpoint's may lag behind).
	id.Timeline = part("SELECT ('x' || substr(pg_walfile_name(pg_current_wal_lsn()), 1, 8))::bit(32)::bigint")
	id.Database = part("SELECT oid::bigint FROM pg_database WHERE datname = current_database()")
	return id, id.System != nil && id.Timeline != nil && id.Database != nil
}

// CheckIdentity compares the database server with the one the feed last ran on. On a server that does not match (a
// restore from a backup, or a failover to a standby that may have missed commits), the seqs after the restored
// last_seq were handed out before, for changes that may be lost: it starts a new feed (a new feed_id) and drops every
// peer cursor in the same transaction, so every peer resyncs from a snapshot instead of trusting its cursor. Parts
// the role cannot read are not compared; the node then logs a warning and sets
// stashyard_replication_feed_identity_unverified.
func (s *Service) CheckIdentity(ctx context.Context, q db.Conn) error {
	cur, complete := readIdentity(ctx, q)
	if complete {
		metrics.ReplicationIdentityUnverified.Set(0)
	} else {
		metrics.ReplicationIdentityUnverified.Set(1)
		s.log.Warn("replication: cannot read all of the database server's identity, so a restore or a failover that "+
			"loses commits may go unnoticed by peers; grant the database role pg_monitor (or EXECUTE on "+
			"pg_control_system() and pg_walfile_name())", "systemIdentifier", cur.System != nil,
			"timeline", cur.Timeline != nil, "database", cur.Database != nil)
	}
	return db.Tx(ctx, q, func(tx pgx.Tx) error {
		var was serverIdentity
		var feedID string
		if err := tx.QueryRow(ctx, `SELECT feed_id::text, pg_system_id, pg_timeline, pg_database
			FROM replication_feed_state FOR UPDATE`).Scan(&feedID, &was.System, &was.Timeline, &was.Database); err != nil {
			return err
		}
		changed := differs(was.System, cur.System) || differs(was.Timeline, cur.Timeline) ||
			differs(was.Database, cur.Database)
		if changed {
			if _, err := tx.Exec(ctx, "DELETE FROM replication_peer_cursors"); err != nil {
				return err
			}
		}
		var next string
		if err := tx.QueryRow(ctx, `UPDATE replication_feed_state SET
				feed_id = CASE WHEN $1 THEN gen_random_uuid() ELSE feed_id END,
				pg_system_id = coalesce($2, pg_system_id), pg_timeline = coalesce($3, pg_timeline),
				pg_database = coalesce($4, pg_database)
			RETURNING feed_id::text`, changed, cur.System, cur.Timeline, cur.Database).Scan(&next); err != nil {
			return err
		}
		if changed {
			metrics.ReplicationFeedRestarts.Inc()
			s.log.Warn("replication: the database server is not the one the feed ran on (a restore from a backup, or a "+
				"failover); started a new feed, and every peer resyncs from a snapshot", "previousFeed", feedID,
				"feed", next, "systemIdentifier", fmtID(was.System, cur.System), "timeline", fmtID(was.Timeline, cur.Timeline),
				"database", fmtID(was.Database, cur.Database))
		}
		return nil
	})
}

// differs reports whether a part of the identity is known both before and now, and changed.
func differs(was, now *int64) bool { return was != nil && now != nil && *was != *now }

func fmtID(was, now *int64) string {
	f := func(v *int64) string {
		if v == nil {
			return "unknown"
		}
		return fmt.Sprint(*v)
	}
	return f(was) + " -> " + f(now)
}
