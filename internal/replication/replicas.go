// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// Replica states (replication_replicas.state).
const (
	// StateBackfill: copying the home's snapshot, before following its feed.
	StateBackfill = "backfill"
	// StateLive: following the home's feed.
	StateLive = "live"
	// StateStalled: pulls keep failing; they are still retried, with backoff.
	StateStalled = "stalled"
	// StateDiverged: the replica cannot follow its home without a resync from a snapshot (its cursor was refused and
	// replication.autoResync is off, the home deleted the repository, or the home sent an older epoch).
	StateDiverged = "diverged"
	// StatePaused: an admin paused the replica.
	StatePaused = "paused"
)

// Divergence reasons (replication_divergence.reason).
const (
	// DivergenceLocalHold is a legal hold placed at the replica itself: it wins over the home's changes to the path.
	DivergenceLocalHold = "local_hold"
	// DivergenceHeld is a change of the home's not applied because of a hold placed at the replica.
	DivergenceHeld = "held"
	// DivergenceReleased is a hold placed at the replica and released since: the path is compared with the home
	// again.
	DivergenceReleased = "local_hold_released"
	// DivergenceInRelease is a change not applied because a release or build at the replica pins the artifact.
	DivergenceInRelease = "in_release"
	// DivergenceDigestMismatch is content from the home that did not match its digest or size: never committed.
	DivergenceDigestMismatch = "digest_mismatch"
)

// replicaChanged keeps a replica's state in step with its definition, in the transaction that changes it: the
// repository's home (replication_home) and its replication_replicas row. A change of the peer, the repository at the
// home, or the filters starts it again from a snapshot.
func (s *Service) replicaChanged(ctx context.Context, tx pgx.Tx, id int64, old, cur *repo.Repository) error {
	if !cur.IsReplica() {
		return fmt.Errorf("%w: %s is a replica of a repository at peer site %s and stays one; promoting a replica "+
			"is not supported yet: delete and create the repository to make it a home", httpx.ErrConflict, cur.Name,
			old.Local.Replica.Peer)
	}
	if old == nil || !old.IsReplica() {
		if err := allNodesKnowReplicas(ctx, tx); err != nil {
			return err
		}
	}
	rc := cur.Local.Replica
	tag, err := tx.Exec(ctx, `UPDATE repositories r SET replication_home = p.id FROM replication_peers p
		WHERE r.id = $1 AND p.name = $2`, id, rc.Peer)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("%w: local.replica.peer: no peer %s; create it first (stashyard admin replication create-peer)",
			repo.ErrInvalid, rc.Peer)
	}
	restart := old == nil || !old.IsReplica()
	// A new home (another peer or repository) has epochs of its own: what the replica saw of the old one goes.
	newHome := restart
	if !restart {
		o := old.Local.Replica
		newHome = o.Peer != rc.Peer || o.HomeRepository(old.Name) != rc.HomeRepository(cur.Name)
		restart = newHome || !slices.Equal(o.Include, rc.Include) || !slices.Equal(o.Exclude, rc.Exclude)
	}
	_, err = tx.Exec(ctx, `INSERT INTO replication_replicas AS x (repository_id, home_repository) VALUES ($1, $2)
		ON CONFLICT (repository_id) DO UPDATE SET home_repository = excluded.home_repository, updated_at = clock_timestamp(),
			state = CASE WHEN $3 AND x.state <> 'paused' THEN 'backfill' ELSE x.state END,
			home_uid = CASE WHEN $3 THEN NULL ELSE x.home_uid END,
			feed_id = CASE WHEN $3 THEN NULL ELSE x.feed_id END,
			epoch = CASE WHEN $3 THEN NULL ELSE x.epoch END,
			home_epoch = CASE WHEN $4 THEN NULL ELSE x.home_epoch END,
			home_fenced_seq = CASE WHEN $3 THEN NULL ELSE x.home_fenced_seq END,
			cursor = CASE WHEN $3 THEN 0 ELSE x.cursor END,
			backfill_head = CASE WHEN $3 THEN NULL ELSE x.backfill_head END,
			backfill_after = CASE WHEN $3 THEN NULL ELSE x.backfill_after END,
			last_seq = CASE WHEN $3 THEN NULL ELSE x.last_seq END,
			last_fingerprint = CASE WHEN $3 THEN NULL ELSE x.last_fingerprint END,
			last_error = CASE WHEN $3 THEN NULL ELSE x.last_error END
		-- Other changes (such as the puller copying the home's definition) leave the row, and its updated_at, as is.
		WHERE $3 OR x.home_repository <> excluded.home_repository`, id, rc.HomeRepository(cur.Name), restart, newHome)
	if err == nil {
		s.KickPuller()
	}
	return err
}

// allNodesKnowReplicas refuses to make a repository a replica while a live node runs a build that does not know
// replicas (a rolling upgrade from an earlier release): that node would accept writes to it, which the reconcile
// would then move to the trash, and its updates of the repository would drop local.replica, making it writable.
func allNodesKnowReplicas(ctx context.Context, tx pgx.Tx) error {
	old, err := system.NodesWithout(ctx, tx, system.FeatureReplica)
	if err != nil {
		return err
	}
	if len(old) > 0 {
		return fmt.Errorf("%w: a repository cannot become a replica while nodes of an earlier release serve: %s; "+
			"finish the upgrade first", httpx.ErrConflict, strings.Join(old, ", "))
	}
	return nil
}

// ReplicaStatus is where a replica's pull stands.
type ReplicaStatus struct {
	Repository     string `json:"repository"`
	Peer           string `json:"peer"`
	HomeRepository string `json:"homeRepository"`
	HomeUID        string `json:"homeUid,omitempty"`
	// State is backfill, live, stalled, diverged or paused.
	State  string `json:"state"`
	FeedID string `json:"feedId,omitempty"`
	Epoch  int64  `json:"epoch,omitempty"`
	// Cursor is the seq of the home's feed applied up to; Head the home's last seq at the last pull.
	Cursor int64  `json:"cursor"`
	Head   *int64 `json:"head,omitempty"`
	// BackfillHead and BackfillAfter, while backfilling: the head the snapshot started at, and the last path copied.
	BackfillHead  *int64 `json:"backfillHead,omitempty"`
	BackfillAfter string `json:"backfillAfter,omitempty"`
	// LagEvents counts the home's events of the repository not applied yet, as of the last pull; LagSeconds is the
	// age of the oldest of them (0 when none).
	LagEvents     int64      `json:"lagEvents"`
	LagSeconds    float64    `json:"lagSeconds"`
	LastContactAt *time.Time `json:"lastContactAt,omitempty"`
	LastAppliedAt *time.Time `json:"lastAppliedAt,omitempty"`
	ReconciledAt  *time.Time `json:"reconciledAt,omitempty"`
	LastError     string     `json:"lastError,omitempty"`
	// HomeWarning is what the replica found wrong at its home, such as nodes whose build does not write the feed.
	HomeWarning string `json:"homeWarning,omitempty"`
	// SiteWarning is what is wrong at this site, such as live nodes whose build does not know replicas (they would
	// accept writes to the replica).
	SiteWarning string `json:"siteWarning,omitempty"`
	// Divergence lists the changes not applied because they conflict with the replica's own state (open ones, the
	// first 100); OpenDivergence counts them all. KeptPaths counts the paths whose replica version an administrator
	// kept: they differ from the home until it changes them.
	Divergence     []Divergence `json:"divergence"`
	OpenDivergence int64        `json:"openDivergence"`
	KeptPaths      int64        `json:"keptPaths"`
	// HomeEpoch is the epoch of the home's repository last seen: a home below it is refused (it was superseded by a
	// promotion). HomeFencedSeq is set while the home is fenced: the seq of its fence. Promotable says the replica
	// has applied up to the fence, so it can be promoted without force.
	HomeEpoch     int64  `json:"homeEpoch,omitempty"`
	HomeFencedSeq *int64 `json:"homeFencedSeq,omitempty"`
	Promotable    bool   `json:"promotable"`
	// UnsettledPromotion is a promotion of the replica whose transaction failed in a way that leaves open whether it
	// committed, after its home was told it is pending (tell.go): this site keeps checking until it knows, then
	// cancels it at the home if it did not commit. The replica is not promoted again meanwhile.
	UnsettledPromotion *UnsettledPromotion `json:"unsettledPromotion,omitempty"`
	UpdatedAt          time.Time           `json:"updatedAt"`
}

// Divergence is a change of the home a replica did not apply, or a legal hold placed at the replica.
type Divergence struct {
	ID          int64     `json:"id"`
	Path        string    `json:"path"`
	Reason      string    `json:"reason"`
	HomeSeq     *int64    `json:"homeSeq,omitempty"`
	HomeDigest  string    `json:"homeDigest,omitempty"`
	LocalDigest string    `json:"localDigest,omitempty"`
	DetectedAt  time.Time `json:"detectedAt"`
}

// maxDivergenceShown bounds the divergence a status lists.
const maxDivergenceShown = 100

const replicaStatusColumns = `r.name, p.name, x.home_repository, coalesce(x.home_uid::text, ''), x.state,
	coalesce(x.feed_id::text, ''), coalesce(x.epoch, 0), x.cursor, x.home_head, x.backfill_head,
	coalesce(x.backfill_after, ''), x.lag_events,
	coalesce(extract(epoch FROM now() - x.oldest_unapplied_at), 0)::float8, x.last_contact_at, x.last_applied_at,
	x.reconciled_at, coalesce(x.last_error, ''), coalesce(x.home_warning, ''), x.updated_at, r.id,
	coalesce(x.home_epoch, 0), x.home_fenced_seq, r.replication_promoted->'unsettled', ` + divergenceCounts + `
	FROM replication_replicas x JOIN repositories r ON r.id = x.repository_id
	JOIN replication_peers p ON p.id = r.replication_home`

// Replicas returns the status of every replica at this site, by name.
func (s *Service) Replicas(ctx context.Context) ([]*ReplicaStatus, error) {
	return s.replicaStatus(ctx, "", "")
}

// Replica returns the status of one replica.
func (s *Service) Replica(ctx context.Context, name string) (*ReplicaStatus, error) {
	out, err := s.replicaStatus(ctx, "WHERE r.name = $1", name)
	if err != nil {
		return nil, err
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%w replica %s", ErrNotFound, name)
	}
	return out[0], nil
}

func (s *Service) replicaStatus(ctx context.Context, where, name string) ([]*ReplicaStatus, error) {
	args := []any{}
	if where != "" {
		args = append(args, name)
	}
	rows, err := s.pool.Query(ctx, "SELECT "+replicaStatusColumns+" "+where+" ORDER BY r.name", args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*ReplicaStatus{}
	ids := []int64{}
	for rows.Next() {
		var st ReplicaStatus
		var id int64
		if err := rows.Scan(&st.Repository, &st.Peer, &st.HomeRepository, &st.HomeUID, &st.State, &st.FeedID,
			&st.Epoch, &st.Cursor, &st.Head, &st.BackfillHead, &st.BackfillAfter, &st.LagEvents, &st.LagSeconds,
			&st.LastContactAt, &st.LastAppliedAt, &st.ReconciledAt, &st.LastError, &st.HomeWarning, &st.UpdatedAt,
			&id, &st.HomeEpoch, &st.HomeFencedSeq, &st.UnsettledPromotion, &st.OpenDivergence, &st.KeptPaths); err != nil {
			return nil, err
		}
		st.Promotable = st.State == StateLive && st.HomeFencedSeq != nil && st.Cursor >= *st.HomeFencedSeq &&
			st.UnsettledPromotion == nil
		if st.LagEvents == 0 {
			st.LagSeconds = 0
		}
		st.Divergence = []Divergence{}
		out = append(out, &st)
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(out) > 0 {
		old, err := system.NodesWithout(ctx, s.pool, system.FeatureReplica)
		if err != nil {
			return nil, err
		}
		if len(old) > 0 {
			w := "nodes of an earlier release serve, which do not know replicas and would accept writes to them: " +
				strings.Join(old, ", ") + "; finish the upgrade"
			for _, st := range out {
				st.SiteWarning = w
			}
		}
	}
	for i, id := range ids {
		drows, err := s.pool.Query(ctx, `SELECT id, path, reason, home_seq, coalesce(home_digest, ''),
				coalesce(local_digest, ''), detected_at FROM replication_divergence
			WHERE repository_id = $1 AND resolved_at IS NULL ORDER BY id LIMIT $2`, id, maxDivergenceShown)
		if err != nil {
			return nil, err
		}
		if out[i].Divergence, err = pgx.CollectRows(drows, pgx.RowToStructByPos[Divergence]); err != nil {
			return nil, err
		}
	}
	return out, nil
}

// Replica actions.
const (
	// ActionResync copies the home's snapshot again, then follows the feed from its head.
	ActionResync = "resync"
	// ActionRetry retries a stalled replica now, and retries the divergence parked behind a released hold.
	ActionRetry = "retry"
	// ActionPause stops pulling; ActionResume starts again.
	ActionPause  = "pause"
	ActionResume = "resume"
)

// resumeState is the state a replica goes back to: live if it has a cursor in a feed, else backfill.
const resumeState = `CASE WHEN feed_id IS NULL OR backfill_head IS NOT NULL THEN 'backfill' ELSE 'live' END`

// resyncSet resets a replica to copy its home's snapshot again.
const resyncSet = `state = 'backfill', feed_id = NULL, cursor = 0, backfill_head = NULL, backfill_after = NULL,
	last_seq = NULL, last_fingerprint = NULL, lag_events = 0, oldest_unapplied_at = NULL`

// Act runs an action on a replica, as actor, and returns its status.
func (s *Service) Act(ctx context.Context, name, action, actor, ip string) (*ReplicaStatus, error) {
	var set string
	switch action {
	case ActionResync:
		set = resyncSet + ", last_error = NULL"
	case ActionRetry:
		set = "state = CASE WHEN state IN ('stalled', 'live', 'backfill') THEN " + resumeState + " ELSE state END, last_error = NULL"
	case ActionPause:
		set = "state = 'paused'"
	case ActionResume:
		set = "state = CASE WHEN state = 'paused' THEN " + resumeState + " ELSE state END"
	default:
		return nil, invalid("action must be resync, retry, pause or resume")
	}
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `UPDATE replication_replicas x SET `+set+`, updated_at = clock_timestamp()
			FROM repositories r WHERE r.id = x.repository_id AND r.name = $1`, name)
		if err != nil {
			return err
		}
		if tag.RowsAffected() == 0 {
			return fmt.Errorf("%w replica %s", ErrNotFound, name)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	if action == ActionRetry {
		s.pull.retryNow(name)
	}
	s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.replica." + action, Target: name, IP: ip, Success: true})
	s.KickPuller()
	return s.Replica(ctx, name)
}

// SetLocalHold places or releases a legal hold on an artifact of a replica. A hold placed at a replica wins over its
// home: it is recorded as divergence (local_hold), and the home's changes to the path are parked as divergence until
// it is released. Releasing it compares the path with the home again at the next pull (local_hold_released), which
// restores a hold the home holds too. A hold the home placed is the home's to release: releasing it here fails with
// artifact.ErrHomeHold (409).
func (s *Service) SetLocalHold(ctx context.Context, rp *repo.Repository, path string, hold bool, actor string) (*artifact.Artifact, error) {
	var a *artifact.Artifact
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		var err error
		if a, err = s.artifacts.InTx(tx).SetLocalHold(ctx, rp.ID, path, hold); err != nil {
			return err
		}
		if hold {
			_, err = tx.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, local_digest)
				SELECT $1, $2, $3, $4 WHERE NOT EXISTS (SELECT 1 FROM replication_divergence
					WHERE repository_id = $1 AND path = $2 AND reason = $3 AND resolved_at IS NULL)`,
				rp.ID, path, DivergenceLocalHold, a.Digest)
			return err
		}
		tag, err := tx.Exec(ctx, `UPDATE replication_divergence SET resolved_at = now(), resolved_by = $4
			WHERE repository_id = $1 AND path = $2 AND reason = $3 AND resolved_at IS NULL`,
			rp.ID, path, DivergenceLocalHold, actor)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, local_digest)
			VALUES ($1, $2, $3, $4)`, rp.ID, path, DivergenceReleased, a.Digest)
		return err
	})
	if err == nil {
		s.KickPuller()
	}
	return a, err
}
