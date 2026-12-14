// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

// Moving a repository's home to another site (ADR 0018, docs/replication-runbook.md) takes three explicit,
// audited steps, none of them automatic:
//
//  1. Fence the home: its repository's epoch goes up by one and it accepts no change (replication_fenced_at). Its
//     feed carries the fence, so its replicas learn where the home's last change is (RepositoryRef.FencedSeq).
//  2. Promote a replica: once it has applied up to the fence, it becomes the home, writable, with an epoch above the
//     fenced home's, and its own feed for the repository. A promotion with force skips the checks, for a home that
//     is lost.
//  3. Demote the old home to a replica of the new one. Its writes after the last seq the new home acknowledged (none
//     after a fence the new home applied; some after a forced promotion) are listed as divergence and parked: never
//     overwritten, never applied to the new home, until an administrator resolves them.
//
// Replicas track the highest epoch of their home's repository they have seen, and refuse a home below it: an old
// home that was not fenced (it was unreachable when its replica was forcibly promoted) is never followed again.

// HomeStatus is a repository whose home is this site, as far as replication goes.
type HomeStatus struct {
	Repository string `json:"repository"`
	// Enabled says the repository writes the replication feed; Peers are the peer sites it grants.
	Enabled bool     `json:"enabled"`
	Peers   []string `json:"peers"`
	// Epoch is the repository's replication epoch: raised by a fence, and by the promotion that made this site its
	// home.
	Epoch int64 `json:"epoch"`
	// FencedAt is set while the repository is fenced (read-only) for a promotion elsewhere; FencedFor names the peer
	// whose replica is to be promoted: the only peer whose tells about a promotion (tell.go) it takes.
	FencedAt  *time.Time `json:"fencedAt,omitempty"`
	FencedFor string     `json:"fencedFor,omitempty"`
	// SupersededEpoch is the epoch of a promotion the peer the repository was fenced for confirmed (tell.go): another
	// site was promoted to be its home. It cannot be unfenced; demote it to a replica of the new home.
	SupersededEpoch *int64 `json:"supersededEpoch,omitempty"`
	// Pending is a promotion a peer told this site it is about to commit, and has neither confirmed nor cancelled
	// (tell.go): the repository is not unfenced while it is pending.
	Pending *PendingPromotion `json:"pending,omitempty"`
	// Tell is set at a site promoted to be the repository's home until its old home confirms the promotion; it stays,
	// resolved, if the old home was demoted to a replica of this site without the confirmation getting through.
	Tell *PromotionTell `json:"tell,omitempty"`
	// Warning says what to do next, if anything.
	Warning string `json:"warning,omitempty"`
}

const homeColumns = `r.name, r.config #>> '{local,replication,enabled}' = 'true',
	ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(r.config #> '{local,replication,peers}') = 'array'
		THEN r.config #> '{local,replication,peers}' ELSE '[]'::jsonb END)),
	r.replication_epoch, r.replication_fenced_at, coalesce(r.replication_fenced_for, ''), r.replication_superseded_epoch,
	r.replication_pending_epoch, coalesce(r.replication_pending_peer, ''), r.replication_pending_at,
	CASE WHEN r.replication_promoted->'tell'->>'confirmed' = 'false' OR r.replication_promoted->'tell' ? 'resolved'
		THEN r.replication_promoted->'tell' END
	FROM repositories r WHERE r.kind = 'local' AND r.replication_home IS NULL
	  AND (r.config #>> '{local,replication,enabled}' = 'true' OR r.replication_fenced_at IS NOT NULL
	  	OR r.replication_epoch > 1)`

func scanHome(row pgx.CollectableRow) (*HomeStatus, error) {
	var h HomeStatus
	var (
		enabled      *bool
		pendingEpoch *int64
		pendingPeer  string
		pendingAt    *time.Time
	)
	err := row.Scan(&h.Repository, &enabled, &h.Peers, &h.Epoch, &h.FencedAt, &h.FencedFor, &h.SupersededEpoch, &pendingEpoch,
		&pendingPeer, &pendingAt, &h.Tell)
	h.Enabled = enabled != nil && *enabled
	if pendingEpoch != nil && pendingAt != nil {
		h.Pending = &PendingPromotion{Peer: pendingPeer, Epoch: *pendingEpoch, Since: *pendingAt,
			CancellableAt: pendingAt.Add(PendingPromotionTimeout)}
	}
	switch {
	case h.SupersededEpoch != nil:
		h.Warning = fmt.Sprintf("a peer has seen this repository at epoch %d: another site was promoted to be its "+
			"home; demote this one to a replica of it", *h.SupersededEpoch)
	case h.Pending != nil:
		h.Warning = fmt.Sprintf("peer %s told this site at %s that it is promoting its replica at epoch %d, and has "+
			"neither confirmed nor cancelled it: the repository stays fenced. If that site is lost and did not "+
			"promote, cancel it here from %s on (unfence with cancelPending %d)", h.Pending.Peer,
			h.Pending.Since.UTC().Format(time.RFC3339), h.Pending.Epoch,
			h.Pending.CancellableAt.UTC().Format(time.RFC3339), h.Pending.Epoch)
	case h.Tell != nil && h.Tell.Resolved != "":
	case h.Tell != nil && h.Tell.Refused:
		h.Warning = fmt.Sprintf("the old home, peer site %s, refused to confirm this promotion (%s): it may be "+
			"writable; fence it there and demote it to a replica of this site", h.Tell.Peer, h.Tell.Error)
	case h.Tell != nil:
		h.Warning = fmt.Sprintf("the old home, peer site %s, has not confirmed this promotion yet (retried; last "+
			"error: %s): it stays fenced meanwhile", h.Tell.Peer, h.Tell.Error)
	case h.FencedAt != nil:
		h.Warning = "fenced: read-only until a replica is promoted (then demote this one) or it is unfenced"
	}
	return &h, err
}

// Homes lists the repositories whose home is this site that replicate, are fenced, or were promoted here.
func (s *Service) Homes(ctx context.Context) ([]*HomeStatus, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+homeColumns+" ORDER BY r.name")
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, scanHome)
}

// Home returns one repository whose home is this site.
func (s *Service) Home(ctx context.Context, name string) (*HomeStatus, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+homeColumns+" AND r.name = $1", name)
	if err != nil {
		return nil, err
	}
	h, err := pgx.CollectExactlyOneRow(rows, scanHome)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("%w: %s is not a replicated repository whose home is this site", ErrNotFound, name)
	}
	return h, err
}

// allNodesFence refuses a fence, promotion or demotion while a live node runs a build without FeatureFence: such a
// node would accept writes to a fenced repository.
func allNodesFence(ctx context.Context, q system.Querier) error {
	old, err := system.NodesWithout(ctx, q, system.FeatureFence)
	if err != nil {
		return err
	}
	if len(old) > 0 {
		return fmt.Errorf("%w: nodes of an earlier release serve, which do not refuse writes to a fenced repository: "+
			"%s; finish the upgrade first", httpx.ErrConflict, strings.Join(old, ", "))
	}
	return nil
}

// FenceInput fences a repository.
type FenceInput struct {
	// Peer is the peer site whose replica is to be promoted: the only one whose tells about its promotion the home
	// takes. It must be one the repository grants; by default the only one, if it grants one.
	Peer string `json:"peer,omitempty"`
}

// Fence makes a repository whose home is this site read-only, and raises its epoch, so a replica at another site can
// be promoted in its place without losing a change: every change committed before the fence is in the feed before the
// fence's own row, and none is accepted after it. Fencing a fenced repository changes nothing, but for the peer it is
// fenced for, which can be changed while no promotion is pending.
func (s *Service) Fence(ctx context.Context, name string, in FenceInput, actor, ip string) (*HomeStatus, error) {
	return s.fence(ctx, name, in.Peer, true, actor, ip)
}

// fence fences a repository for peer; unless strict, a peer it cannot be fenced for leaves it fenced for none (a
// demotion fences the repository only to stop writes).
func (s *Service) fence(ctx context.Context, name, peer string, strict bool, actor, ip string) (*HomeStatus, error) {
	changed, forChanged := false, false
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		changed, forChanged = false, false
		if err := allNodesFence(ctx, tx); err != nil {
			return err
		}
		var (
			id                 int64
			kind, fencedFor    string
			replica, fenced    bool
			replicated, exists bool
			pending            bool
			peers              []string
		)
		err := tx.QueryRow(ctx, `SELECT id, kind, replication_home IS NOT NULL, replication_fenced_at IS NOT NULL,
				coalesce(config #>> '{local,replication,enabled}' = 'true', false), true,
				coalesce(replication_fenced_for, ''), replication_pending_epoch IS NOT NULL,
				ARRAY(SELECT jsonb_array_elements_text(CASE WHEN jsonb_typeof(config #> '{local,replication,peers}') = 'array'
					THEN config #> '{local,replication,peers}' ELSE '[]'::jsonb END))
			FROM repositories WHERE name = $1 FOR UPDATE`, name).
			Scan(&id, &kind, &replica, &fenced, &replicated, &exists, &fencedFor, &pending, &peers)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("%w repository %s", ErrNotFound, name)
		case err != nil:
			return err
		case replica:
			return fmt.Errorf("%w: %s is a replica; fence its home site instead", httpx.ErrConflict, name)
		case kind != string(repo.Local) || !replicated:
			return fmt.Errorf("%w: %s is not a local repository with replication enabled: there is no replica to "+
				"promote in its place", httpx.ErrConflict, name)
		}
		forPeer := peer
		switch {
		case peer == "" && fenced:
			forPeer = fencedFor
		case peer == "" && len(peers) == 1:
			forPeer = peers[0]
		case peer == "" && strict:
			return invalid("%s grants %d peers (%s): name the one whose replica is to be promoted (peer)", name,
				len(peers), strings.Join(peers, ", "))
		case !slices.Contains(peers, peer) && strict:
			return invalid("%s does not grant peer %s (local.replication.peers: %s)", name, peer, strings.Join(peers, ", "))
		case !slices.Contains(peers, peer):
			forPeer = ""
		}
		if fenced {
			if forPeer == fencedFor {
				return nil
			}
			if pending {
				return fmt.Errorf("%w: a promotion of peer %s is pending for %s: it stays fenced for that peer",
					httpx.ErrConflict, fencedFor, name)
			}
			forChanged = true
			_, err := tx.Exec(ctx, `UPDATE repositories SET replication_fenced_for = nullif($2, '') WHERE id = $1`, id,
				forPeer)
			return err
		}
		// now() is the transaction's time, which the feed row below is created at too (fenceColumns finds it so).
		if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_epoch = replication_epoch + 1,
			replication_fenced_at = now(), replication_fenced_for = nullif($2, '') WHERE id = $1`, id, forPeer); err != nil {
			return err
		}
		if err := insert(ctx, tx, id, EventRepositoryUpdate, true); err != nil {
			return err
		}
		changed = true
		return s.repos.Changed(ctx, tx, name)
	})
	if err != nil {
		return nil, err
	}
	s.repos.Forget()
	h, err := s.Home(ctx, name)
	if err != nil {
		return nil, err
	}
	if changed || forChanged {
		if changed {
			s.Kick()
		}
		s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.fence", Target: name, IP: ip, Success: true,
			Details: map[string]any{"epoch": h.Epoch, "peer": h.FencedFor}})
		s.log.Warn("replication: repository fenced (read-only) for a promotion at another site", "repository", name,
			"epoch", h.Epoch, "peer", h.FencedFor, "by", actor)
	}
	return h, nil
}

// UnfenceInput confirms unfencing a repository.
type UnfenceInput struct {
	// Force confirms that no replica was promoted in the repository's place.
	Force bool `json:"force"`
	// CancelPending names the epoch of a pending promotion (HomeStatus.Pending) to cancel: the administrator has
	// checked that the peer did not promote. Accepted once it is older than PendingPromotionTimeout.
	CancelPending int64 `json:"cancelPending,omitempty"`
}

// Unfence makes a fenced repository writable again, to abort a planned switchover before any replica was promoted.
// It needs force. It is refused once a peer has confirmed its promotion (unfencing would make two sites writable),
// and while a peer's promotion is pending, unless in.CancelPending names it and it is old enough (tell.go). The
// raised epoch stays.
func (s *Service) Unfence(ctx context.Context, name string, in UnfenceInput, actor, ip string) (*HomeStatus, error) {
	if !in.Force {
		return nil, invalid("unfencing makes the repository writable here again: do it only if no replica was " +
			"promoted in its place (else two sites accept writes); confirm with force")
	}
	var cancelled *PendingPromotion
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		cancelled = nil
		if err := allNodesFence(ctx, tx); err != nil {
			return err
		}
		var (
			id                  int64
			fenced, early       bool
			epoch               int64
			superseded, pending *int64
			pendingPeer         string
			pendingAt           *time.Time
		)
		err := tx.QueryRow(ctx, `SELECT id, replication_fenced_at IS NOT NULL, replication_epoch,
				replication_superseded_epoch, replication_pending_epoch, coalesce(replication_pending_peer, ''),
				replication_pending_at, coalesce(replication_pending_at > now() - make_interval(secs => $2), false)
			FROM repositories WHERE name = $1 AND replication_home IS NULL FOR UPDATE`, name,
			PendingPromotionTimeout.Seconds()).
			Scan(&id, &fenced, &epoch, &superseded, &pending, &pendingPeer, &pendingAt, &early)
		switch {
		case errors.Is(err, pgx.ErrNoRows):
			return fmt.Errorf("%w repository %s (or it is a replica)", ErrNotFound, name)
		case err != nil:
			return err
		case !fenced:
			return fmt.Errorf("%w: %s is not fenced", httpx.ErrConflict, name)
		case superseded != nil && *superseded > epoch:
			return fmt.Errorf("%w: a peer has seen %s at epoch %d, above this site's %d: another site was promoted "+
				"to be its home, and unfencing would make two sites writable; demote this one to a replica instead",
				httpx.ErrConflict, name, *superseded, epoch)
		case pending != nil && in.CancelPending != *pending:
			return fmt.Errorf("%w: peer %s told this site at %s that it is promoting its replica of %s at epoch %d, "+
				"and has neither confirmed nor cancelled it: unfencing could make two sites writable. Check at %s "+
				"that its repository is still a replica (it did not promote); then cancel the promotion here with "+
				"cancelPending %d (stashyard admin replication unfence %s -force -cancel-pending %d)",
				httpx.ErrConflict, pendingPeer, pendingAt.UTC().Format(time.RFC3339), name, *pending, pendingPeer,
				*pending, name, *pending)
		case pending != nil && early:
			return fmt.Errorf("%w: the promotion of peer %s at epoch %d was told to this site at %s, and may still be "+
				"under way: it can be cancelled here from %s on", httpx.ErrConflict, pendingPeer, *pending,
				pendingAt.UTC().Format(time.RFC3339), pendingAt.Add(PendingPromotionTimeout).UTC().Format(time.RFC3339))
		case pending == nil && in.CancelPending != 0:
			return fmt.Errorf("%w: no promotion is pending for %s", httpx.ErrConflict, name)
		}
		if pending != nil {
			cancelled = &PendingPromotion{Peer: pendingPeer, Epoch: *pending, Since: *pendingAt}
		}
		if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_fenced_at = NULL, replication_fenced_for = NULL,
				replication_pending_epoch = NULL, replication_pending_peer = NULL, replication_pending_at = NULL
			WHERE id = $1`, id); err != nil {
			return err
		}
		if err := insert(ctx, tx, id, EventRepositoryUpdate, true); err != nil {
			return err
		}
		return s.repos.Changed(ctx, tx, name)
	})
	if err != nil {
		return nil, err
	}
	s.repos.Forget()
	s.Kick()
	details := map[string]any{}
	if cancelled != nil {
		details["cancelledPromotion"] = map[string]any{"peer": cancelled.Peer, "epoch": cancelled.Epoch,
			"since": cancelled.Since}
		s.log.Warn("replication: a pending promotion cancelled by an administrator", "repository", name,
			"peer", cancelled.Peer, "epoch", cancelled.Epoch, "by", actor)
	}
	s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.unfence", Target: name, IP: ip, Success: true,
		Details: details})
	s.log.Warn("replication: repository unfenced; it accepts writes again", "repository", name, "by", actor)
	return s.Home(ctx, name)
}

// changeKey carries a promotion or a demotion to the repository change hook, in the context of the update that makes
// it: only Promote and Demote turn a replica into a home and a home into a replica.
type changeKey struct{}

type promotion struct {
	// seen is the home's epoch as the replica saw it live (0 if not asked); epoch is the epoch the promotion set.
	seen, epoch int64
	// tell is the promotion as the old home was told it is pending (nil with force): it must set that epoch.
	tell *PromotionTell
	// txid is the id of the transaction that makes the promotion (pg_current_xact_id), once it got that far: if the
	// promotion fails, its status says whether it committed (tell.go).
	txid int64
}

type demotion struct {
	peer  string
	force bool
	// home is the new home's answer for the repository, or nil if it could not be asked (with force).
	home *RepositoryDoc
	// homeEpoch is the new home's epoch for the repository: as it reported it, else as given or confirmed here
	// (unverified).
	homeEpoch  int64
	unverified bool
	// listed counts the writes listed as divergence; noCursor says the new home had no cursor here.
	listed   int64
	noCursor bool
}

// promoted makes a replica, whose definition no longer names a home, the home of its repository in tx: its epoch
// goes above every epoch it has seen of its home (to the epoch the home was told of, without force), and its
// replica state goes.
func (s *Service) promoted(ctx context.Context, tx pgx.Tx, id int64, old *repo.Repository) error {
	p, ok := ctx.Value(changeKey{}).(*promotion)
	if !ok {
		return fmt.Errorf("%w: %s is a replica of a repository at peer site %s; promote it to make it the home "+
			"(stashyard admin replication promote %s)", httpx.ErrConflict, old.Name, old.Local.Replica.Peer, old.Name)
	}
	if err := allNodesFence(ctx, tx); err != nil {
		return err
	}
	if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text::bigint`).Scan(&p.txid); err != nil {
		return err
	}
	// What the replica did not hold of its home: the old home, demoted, lists its artifacts there.
	rc := old.Local.Replica
	promotedInfo := Promoted{Include: rc.Include, Exclude: rc.Exclude}
	rows, err := tx.Query(ctx, `SELECT DISTINCT path FROM replication_divergence
		WHERE repository_id = $1 AND resolved_at IS NULL ORDER BY path`, id)
	if err != nil {
		return err
	}
	if promotedInfo.Parked, err = pgx.CollectRows(rows, pgx.RowTo[string]); err != nil {
		return err
	}
	// The paths whose version here an administrator kept over the home's (divergence resolved as "replica", while
	// the home has not changed them since): the old home's version there was never held here either.
	rows, err = tx.Query(ctx, `SELECT DISTINCT path FROM replication_divergence
		WHERE repository_id = $1 AND resolution = 'replica' AND NOT details ? 'superseded' ORDER BY path`, id)
	if err != nil {
		return err
	}
	kept, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		return err
	}
	for _, path := range kept {
		if !slices.Contains(promotedInfo.Parked, path) {
			promotedInfo.Kept = append(promotedInfo.Kept, path)
		}
	}
	var tell any
	if p.tell != nil {
		b, _ := json.Marshal(p.tell)
		tell = string(b)
	}
	err = tx.QueryRow(ctx, `UPDATE repositories r SET replication_home = NULL, replication_fenced_at = NULL,
			replication_fenced_for = NULL, replication_superseded_epoch = NULL, replication_pending_epoch = NULL, replication_pending_peer = NULL,
			replication_pending_at = NULL,
			replication_promoted = jsonb_build_object('include', $3::jsonb, 'exclude', $4::jsonb, 'parked', $5::jsonb,
				'kept', $7::jsonb, 'at', now()) || CASE WHEN $6::jsonb IS NULL THEN '{}'::jsonb ELSE jsonb_build_object('tell', $6::jsonb) END,
			replication_epoch = greatest(r.replication_epoch,
				coalesce((SELECT x.home_epoch FROM replication_replicas x WHERE x.repository_id = r.id), 0), $2) + 1
		WHERE r.id = $1 RETURNING r.replication_epoch`, id, p.seen, jsonList(promotedInfo.Include),
		jsonList(promotedInfo.Exclude), jsonList(promotedInfo.Parked), tell, jsonList(promotedInfo.Kept)).Scan(&p.epoch)
	if err != nil {
		return err
	}
	if p.tell != nil && p.epoch != p.tell.Epoch {
		return fmt.Errorf("%w: the promotion would set epoch %d, not %d as its home was told: the replica has seen a "+
			"higher epoch since; promote again", httpx.ErrConflict, p.epoch, p.tell.Epoch)
	}
	if _, err = tx.Exec(ctx, `DELETE FROM replication_replicas WHERE repository_id = $1`, id); err != nil {
		return err
	}
	if s.promoting != nil {
		return s.promoting(ctx, p.txid)
	}
	return nil
}

// demoted completes the demotion of a home to a replica in tx (replicaChanged has made it one): the writes in its feed
// after the last seq the new home acknowledged are listed as divergence, parked until resolved; the fence ends (a
// replica is read-only anyway), the epoch it reached is the least the new home must have, and the cursors of its
// peers go.
func (s *Service) demoted(ctx context.Context, tx pgx.Tx, id int64, old, cur *repo.Repository) error {
	d, ok := ctx.Value(changeKey{}).(*demotion)
	if !ok {
		if old.Replicated() || old.Fenced() {
			return fmt.Errorf("%w: %s is the home of replicas at other sites; demote it to make it a replica "+
				"(stashyard admin replication demote %s -peer ...)", httpx.ErrConflict, old.Name, old.Name)
		}
		return nil
	}
	if err := allNodesFence(ctx, tx); err != nil {
		return err
	}
	uid, acked, err := newHomeCursor(ctx, tx, cur.Name, d.peer, d.force)
	if err != nil {
		return err
	}
	d.noCursor = acked == nil
	if acked != nil {
		tag, err := tx.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, local_digest, details)
			SELECT $1, f.path, $4, a.blob_digest,
				jsonb_build_object('seq', f.seq, 'event', f.type, 'epoch', f.repository_epoch, 'at', f.created_at)
			FROM (SELECT DISTINCT ON (path) path, seq, type, repository_epoch, created_at FROM replication_feed
				WHERE repository_uid = $2::uuid AND path <> '' AND (seq IS NULL OR seq > $3)
				ORDER BY path, id DESC) f
			LEFT JOIN artifacts a ON a.repository_id = $1 AND a.path = f.path`, id, uid, *acked, DivergenceUnreplicated)
		if err != nil {
			return err
		}
		d.listed = tag.RowsAffected()
	}
	if d.home != nil && d.home.Promoted != nil {
		n, err := s.listNeverHeld(ctx, tx, id, d.home.Promoted, cur.Local.Replica)
		if err != nil {
			return err
		}
		d.listed += n
	}
	if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_fenced_at = NULL, replication_fenced_for = NULL,
			replication_superseded_epoch = NULL, replication_pending_epoch = NULL, replication_pending_peer = NULL, replication_pending_at = NULL,
			replication_promoted = NULL
		WHERE id = $1`, id); err != nil {
		return err
	}
	// The replica follows its new home from the epoch the new home holds the repository at (Demote found it). This
	// site's own epoch may be higher (fenced and unfenced while it was cut off), and is no measure of the new home's.
	if _, err := tx.Exec(ctx, `UPDATE replication_replicas SET home_epoch = $2 WHERE repository_id = $1`, id,
		d.homeEpoch); err != nil {
		return err
	}
	_, err = tx.Exec(ctx, `DELETE FROM replication_peer_cursors WHERE repository_uid = $1::uuid`, uid)
	return err
}

// newHomeCursor reads, at a home being demoted (repository name), the cursor of the new home (peer) in its feed:
// the last seq it acknowledged, nil if it has none. Without force, it refuses a demotion that could not list every
// write the new home lacks: it has no cursor, or retention deleted rows it had not read. It also returns the
// repository's uid.
func newHomeCursor(ctx context.Context, q dbq, name, peer string, force bool) (string, *int64, error) {
	var (
		uid          string
		acked, floor *int64
	)
	err := q.QueryRow(ctx, `SELECT r.uid::text, c.acked_seq, c.floor_seq FROM repositories r
		LEFT JOIN replication_peers p ON p.name = $2
		LEFT JOIN replication_peer_cursors c ON c.repository_uid = r.uid AND c.peer_id = p.id
		WHERE r.name = $1`, name, peer).Scan(&uid, &acked, &floor)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "", nil, fmt.Errorf("%w repository %s", ErrNotFound, name)
	case err != nil:
		return "", nil, err
	case acked == nil && !force:
		return "", nil, fmt.Errorf("%w: peer %s never followed %s from this site (it has no cursor here), so the "+
			"writes it lacks cannot be listed; with force, nothing is listed and the replica converges every path to "+
			"its new home (replaced versions go to its trash only for deletions)", httpx.ErrConflict, peer, name)
	case acked != nil && *floor > *acked && !force:
		return "", nil, fmt.Errorf("%w: retention deleted feed rows of %s that peer %s had not read (up to seq %d, "+
			"it read up to %d), so the writes it lacks cannot all be listed; confirm with force", httpx.ErrConflict,
			name, peer, *floor, *acked)
	}
	return uid, acked, nil
}

// listNeverHeld lists, at a home being demoted (repository id) in tx, its artifacts the new home never held as this
// site had them, by what the new home reported of its promotion: paths outside the patterns it replicated with, paths
// whose changes it had parked, and paths where an administrator kept its own version over this site's. Each is listed as unreplicated divergence, unless listed already; paths the
// replica this site becomes leaves out (rc's patterns) are left as they are anyway. It returns how many it listed.
func (s *Service) listNeverHeld(ctx context.Context, tx pgx.Tx, id int64, p *Promoted, rc *repo.Replica) (int64, error) {
	// The reason each listed path was not held: parked or kept; "filtered" for the paths outside the patterns.
	held := map[string]string{}
	for _, path := range p.Parked {
		held[path] = "parked"
	}
	for _, path := range p.Kept {
		if held[path] == "" {
			held[path] = "kept"
		}
	}
	paths := append(slices.Clone(p.Parked), p.Kept...)
	type entry struct{ path, digest string }
	var list []entry
	// Without patterns, only the parked and kept paths are looked at, not every artifact.
	filtered := len(p.Include) > 0 || len(p.Exclude) > 0
	if !filtered && len(paths) == 0 {
		return 0, nil
	}
	rows, err := tx.Query(ctx, `SELECT a.path, a.blob_digest FROM artifacts a WHERE a.repository_id = $1
		AND ($3 OR a.path = ANY($4))
		AND NOT EXISTS (SELECT 1 FROM replication_divergence d WHERE d.repository_id = a.repository_id
			AND d.path = a.path AND d.reason = $2 AND d.resolved_at IS NULL)
		ORDER BY a.path`, id, DivergenceUnreplicated, filtered, paths)
	if err != nil {
		return 0, err
	}
	var e entry
	if _, err := pgx.ForEachRow(rows, []any{&e.path, &e.digest}, func() error {
		if wanted(rc.Include, rc.Exclude, e.path) && (held[e.path] != "" || !wanted(p.Include, p.Exclude, e.path)) {
			list = append(list, e)
		}
		return nil
	}); err != nil {
		return 0, err
	}
	for _, e := range list {
		reason := held[e.path]
		if reason == "" {
			reason = "filtered"
		}
		if _, err := tx.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, local_digest, details)
			VALUES ($1, $2, $3, $4, jsonb_build_object('neverHeld', $5::text, 'promotedAt', $6::timestamptz))`,
			id, e.path, DivergenceUnreplicated, e.digest, reason, p.At); err != nil {
			return 0, err
		}
	}
	return int64(len(list)), nil
}

// jsonList encodes a list of strings as a JSON array, [] for none.
func jsonList(l []string) string {
	if l == nil {
		l = []string{}
	}
	b, _ := json.Marshal(l)
	return string(b)
}

// PromoteInput promotes a replica.
type PromoteInput struct {
	// Force promotes without checking that the home is fenced and every change of it applied here: for a home that
	// is lost. Its writes this replica had not applied are listed as divergence when it is demoted.
	Force bool `json:"force"`
	// Peers are the peer sites the promoted repository grants (local.replication.peers); its old home by default, so
	// that it can be demoted to a replica of this site.
	Peers []string `json:"peers,omitempty"`
}

// PromoteResult is a promoted repository.
type PromoteResult struct {
	Repository string `json:"repository"`
	// OldHome is the peer site that was the repository's home, and Cursor the seq of its feed applied here.
	OldHome string `json:"oldHome"`
	Cursor  int64  `json:"cursor"`
	Epoch   int64  `json:"epoch"`
	Forced  bool   `json:"forced"`
	// Warnings say what to do at the old home.
	Warnings []string    `json:"warnings"`
	Home     *HomeStatus `json:"home"`
}

// peerClient returns a client for the peer site named, which this site pulls from.
func (s *Service) peerClient(ctx context.Context, name string) (*client, error) {
	row := &replicaRow{}
	err := s.pool.QueryRow(ctx, `SELECT id, name, coalesce(url, ''), coalesce(cert_sha256, ''), coalesce(ca_cert, ''),
			coalesce(sealed_key, '')
		FROM replication_peers WHERE name = $1`, name).
		Scan(&row.peer.ID, &row.peer.Name, &row.peer.URL, &row.peer.Pin, &row.peer.CACert, &row.sealedKey)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, invalid("no peer %s; create it first (stashyard admin replication create-peer)", name)
	}
	if err != nil {
		return nil, err
	}
	if row.peer.URL == "" || row.sealedKey == "" {
		return nil, invalid("peer %s has no url or replication key to pull with; set them (stashyard admin "+
			"replication update-peer %s -peer-url ... -key-file ...)", name, name)
	}
	return s.clientFor(row)
}

// errHomeCheck wraps a failed check of the home for a promotion without force.
var errHomeCheck = fmt.Errorf("%w: the replica cannot be promoted yet", httpx.ErrConflict)

// Promote makes a replica the home of its repository, as actor. Without force it first asks the home: the home's
// repository must be fenced, and this replica must have applied every change up to the fence, so nothing is lost and
// the old home accepts no more writes. With force (the home is lost) it promotes at once, with a warning: the old
// home, if it still runs, accepts writes until it is fenced and demoted.
func (s *Service) Promote(ctx context.Context, name string, in PromoteInput, actor, ip string) (*PromoteResult, error) {
	if err := allNodesFence(ctx, s.pool); err != nil {
		return nil, err
	}
	rp, err := s.repos.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	if !rp.IsReplica() {
		return nil, fmt.Errorf("%w: %s is not a replica", httpx.ErrConflict, name)
	}
	rows, err := s.replicaRows(ctx)
	if err != nil {
		return nil, err
	}
	var row *replicaRow
	for _, r := range rows {
		if r.name == name {
			row = r
		}
	}
	if row == nil {
		return nil, fmt.Errorf("%w replica %s", ErrNotFound, name)
	}
	var unsettled *UnsettledPromotion
	if err := s.pool.QueryRow(ctx, `SELECT replication_promoted->'unsettled' FROM repositories WHERE id = $1`,
		row.repoID).Scan(&unsettled); err != nil {
		return nil, err
	}
	if unsettled != nil {
		return nil, fmt.Errorf("%w: an earlier promotion of %s at epoch %d failed, and whether it committed is not "+
			"known yet (%s); this site keeps checking, and cancels it at the old home if it did not commit: wait "+
			"until get-replica %s no longer shows it (unsettledPromotion)", httpx.ErrConflict, name,
			unsettled.Tell.Epoch, unsettled.Error, name)
	}
	row.rp = rp
	peers := in.Peers
	if len(peers) == 0 {
		peers = []string{row.peer.Name}
	}
	// Checked before the home is told: a promotion refused here leaves nothing pending there.
	if err := (&repo.Replication{Enabled: true, Peers: peers}).Validate(); err != nil {
		return nil, err
	}
	p := &promotion{}
	res := &PromoteResult{Repository: name, OldHome: row.peer.Name, Cursor: row.cursor, Forced: in.Force,
		Warnings: []string{}}
	if !in.Force {
		if p.seen, p.tell, err = s.promoteAtHome(ctx, row); err != nil {
			return nil, err
		}
	} else {
		res.Warnings = append(res.Warnings, fmt.Sprintf("promoted without checking the home: if peer site %s still "+
			"runs, it accepts writes to %s until it is fenced. When it is back, demote it to a replica of this site "+
			"(at %s: stashyard admin replication demote %s -peer <this site>): its writes after seq %d are then "+
			"listed there as divergence, to reconcile by hand", row.peer.Name, row.homeRepo, row.peer.Name,
			row.homeRepo, row.cursor))
		if row.state != StateLive {
			res.Warnings = append(res.Warnings, fmt.Sprintf("the replica was %s, not live: it may lack changes the "+
				"home made", row.state))
		}
	}
	next := rp.Clone()
	next.Local.Replica = nil
	next.Local.Replication = &repo.Replication{Enabled: true, Peers: peers}
	if _, err := s.repos.UpdateFromHome(context.WithValue(ctx, changeKey{}, p), name, next); err != nil {
		if p.tell == nil {
			return nil, err
		}
		// The old home was told the promotion is pending: unless it committed after all, it is cancelled there.
		if err := s.abandonPromotion(ctx, row.repoID, name, p.tell, p.txid, err); err != nil {
			return nil, err
		}
		p.epoch = p.tell.Epoch
		s.repos.Forget()
	}
	res.Epoch = p.epoch
	if p.tell != nil {
		// Only the confirmation makes the old home record that it was superseded; until then it stays fenced.
		for attempt := 1; ; attempt++ {
			err := s.confirmTell(ctx, row.repoID, name, p.tell)
			var refused *errTellRefused
			if err == nil {
				break
			}
			if errors.As(err, &refused) {
				res.Warnings = append(res.Warnings, fmt.Sprintf("the old home, peer site %s, refused to confirm the "+
					"promotion (%s): it may be writable; fence it there and demote it to a replica of this site",
					row.peer.Name, refused.msg))
				break
			}
			if attempt == 3 {
				res.Warnings = append(res.Warnings, fmt.Sprintf("the old home, peer site %s, could not be told the "+
					"promotion committed (%v): it stays fenced, and this site keeps telling it (stashyard admin "+
					"replication get-home %s)", row.peer.Name, err, name))
				break
			}
			select {
			case <-ctx.Done():
			case <-time.After(time.Duration(attempt) * 500 * time.Millisecond):
			}
		}
	}
	s.Kick()
	s.KickPuller()
	s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.promote", Target: name, IP: ip, Success: true,
		Details: map[string]any{"oldHome": row.peer.Name, "homeRepository": row.homeRepo, "cursor": row.cursor,
			"epoch": p.epoch, "force": in.Force, "state": row.state, "peers": peers}})
	if in.Force {
		s.log.Warn("replication: replica promoted by force", "repository", name, "oldHome", row.peer.Name,
			"cursor", row.cursor, "epoch", p.epoch, "by", actor)
	} else {
		s.log.Info("replication: replica promoted", "repository", name, "oldHome", row.peer.Name, "epoch", p.epoch,
			"by", actor)
	}
	if res.Home, err = s.Home(ctx, name); err != nil {
		return nil, err
	}
	return res, nil
}

// promoteAtHome readies a promotion without force with the replica's home, and returns the epoch the home's
// repository is at, and the promotion as the home was told it. The home must be fenced, with every change up to the
// fence applied here (checkPromotable). Then the home is told the promotion is pending at the epoch it will set
// (tell.go): from then on it is not unfenced until the promotion is confirmed or cancelled, so two sites can never
// both accept writes once it commits. Only then is the home checked again, as it may have been unfenced before it
// was told.
func (s *Service) promoteAtHome(ctx context.Context, row *replicaRow) (int64, *PromotionTell, error) {
	seen, err := s.checkPromotable(ctx, row)
	if err != nil {
		return 0, nil, err
	}
	var own int64
	if err := s.pool.QueryRow(ctx, `SELECT replication_epoch FROM repositories WHERE id = $1`, row.repoID).
		Scan(&own); err != nil {
		return 0, nil, err
	}
	t := &PromotionTell{Peer: row.peer.Name, Repository: row.homeRepo, UID: row.homeUID,
		Epoch: max(own, row.homeEpoch, seen) + 1}
	if err := s.sendTell(ctx, t, tellPending); err != nil {
		return 0, nil, fmt.Errorf("%w: its home, peer site %s, could not be told of the promotion (%v); try again, or "+
			"promote with force if the home site is lost", errHomeCheck, row.peer.Name, err)
	}
	if _, err = s.checkPromotable(ctx, row); err != nil {
		cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), docTimeout)
		defer cancel()
		if cerr := s.sendTell(cctx, t, tellCancel); cerr != nil {
			return 0, nil, fmt.Errorf("%w; the home was told the promotion is pending at epoch %d, and could not be "+
				"told it is cancelled (%v): promote again, or cancel it there once %s have passed (stashyard admin "+
				"replication unfence %s -force -cancel-pending %d)", err, t.Epoch, cerr, PendingPromotionTimeout,
				row.homeRepo, t.Epoch)
		}
		return 0, nil, err
	}
	return t.Epoch - 1, t, nil
}

// checkPromotable asks a replica's home whether the replica can be promoted without force: the home is fenced, and
// the replica has applied every change up to the fence. It returns the home's epoch.
func (s *Service) checkPromotable(ctx context.Context, row *replicaRow) (int64, error) {
	if row.feedID == "" || row.backfillHead != nil || row.state != StateLive {
		return 0, fmt.Errorf("%w: it is %s, not live; wait until it follows its home, or promote with force if "+
			"the home is lost", errHomeCheck, row.state)
	}
	c, err := s.clientFor(row)
	if err != nil {
		return 0, err
	}
	// A feed request from the replica's cursor: it reports the cursor to the home, which then knows that this site
	// holds everything up to it (a demotion of the home lists nothing it has), and names the home's fence.
	rc := row.rp.Local.Replica
	args := feedArgs{uid: row.homeUID, feedID: row.feedID, after: row.cursor, include: rc.Include, exclude: rc.Exclude,
		epoch: row.homeEpoch, limit: 1}
	if row.lastSeq != nil {
		args.last, args.fingerprint = *row.lastSeq, row.lastFP
	}
	page, err := c.feed(ctx, row.homeRepo, args)
	if err != nil {
		return 0, fmt.Errorf("%w: its home, peer site %s, cannot be asked (%v); if the home site is lost, promote "+
			"with force", errHomeCheck, row.peer.Name, err)
	}
	ref := page.Repository
	switch {
	case ref.Epoch < row.homeEpoch:
		return 0, fmt.Errorf("%w: the home's repository is at epoch %d, below epoch %d this replica has seen",
			errHomeCheck, ref.Epoch, row.homeEpoch)
	case !ref.Fenced:
		return 0, fmt.Errorf("%w: its home is not fenced; fence %s at peer site %s first (stashyard admin replication "+
			"fence %s), or promote with force if the home site is lost", errHomeCheck, row.homeRepo, row.peer.Name,
			row.homeRepo)
	case ref.FencedSeq == nil:
		return 0, fmt.Errorf("%w: the home's fence is not in its feed yet; try again in a few seconds", errHomeCheck)
	case row.cursor < *ref.FencedSeq || len(page.Events) > 0:
		return 0, fmt.Errorf("%w: it has applied the home's feed up to seq %d, and the fence is at seq %d; try again "+
			"once it has caught up (stashyard admin replication get-replica %s)", errHomeCheck, row.cursor,
			*ref.FencedSeq, row.name)
	}
	return ref.Epoch, nil
}

// DemoteInput demotes a home to a replica of the site promoted in its place.
type DemoteInput struct {
	// Peer is the new home; Repository the repository's name there (this one's by default); Include and Exclude
	// filter the paths replicated, as local.replica does.
	Peer       string   `json:"peer"`
	Repository string   `json:"repository,omitempty"`
	Include    []string `json:"include,omitempty"`
	Exclude    []string `json:"exclude,omitempty"`
	// Force demotes even if the new home's cursor here cannot tell which writes it lacks (it never followed the
	// repository from this site, or retention deleted rows it had not read): then nothing, or not everything, is
	// listed. It also demotes without asking the new home, if it cannot be reached.
	Force bool `json:"force"`
	// HomeEpoch is the new home's epoch for the repository, for a forced demotion that cannot ask the new home:
	// the replica refuses the new home below it. Without it, the epoch the new home confirmed to this site of its
	// promotion (supersededEpoch) is taken; if there is none, the demotion is refused. When the new home answers,
	// a HomeEpoch given must be the epoch it reports (else 409). One taken unverified is audited as such: set too
	// high, the replica refuses its real home's epoch (it stops as diverged) until it is demoted again.
	HomeEpoch int64 `json:"homeEpoch,omitempty"`
}

// DemoteResult is a demoted repository.
type DemoteResult struct {
	Repository string `json:"repository"`
	NewHome    string `json:"newHome"`
	// Unreplicated counts the writes listed as divergence: made here after the last seq the new home acknowledged.
	Unreplicated int64          `json:"unreplicated"`
	Warnings     []string       `json:"warnings"`
	Replica      *ReplicaStatus `json:"replica"`
}

// Demote makes a repository whose home is this site a replica of the site promoted in its place, as actor. It fences
// the repository first (if it is not), then, in one transaction, lists the writes the new home never acknowledged as
// divergence, which stay parked until an administrator resolves them, and makes it a replica: it follows the new home
// from a snapshot.
func (s *Service) Demote(ctx context.Context, name string, in DemoteInput, actor, ip string) (*DemoteResult, error) {
	if !repo.PeerNameRE.MatchString(in.Peer) {
		return nil, invalid("peer must name the peer site promoted in this site's place")
	}
	// Everything is checked before the repository is fenced: a demotion that cannot go ahead changes nothing.
	rc := &repo.Replica{Peer: in.Peer, Repository: in.Repository, Include: in.Include, Exclude: in.Exclude}
	if rc.Repository == name {
		rc.Repository = ""
	}
	if err := rc.Validate(); err != nil {
		return nil, err
	}
	if in.HomeEpoch < 0 {
		return nil, invalid("homeEpoch must be the new home's epoch for the repository (a positive number)")
	}
	rp, err := s.repos.Get(ctx, name)
	if err != nil {
		return nil, err
	}
	if rp.IsReplica() {
		return nil, fmt.Errorf("%w: %s is a replica already", httpx.ErrConflict, name)
	}
	if rp.Kind != repo.Local {
		return nil, fmt.Errorf("%w: %s is not a local repository", httpx.ErrConflict, name)
	}
	c, err := s.peerClient(ctx, in.Peer)
	if err != nil {
		return nil, err
	}
	d := &demotion{peer: in.Peer, force: in.Force}
	var warnings []string
	if d.home, err = c.repository(ctx, rc.HomeRepository(name), ""); err != nil {
		if !in.Force {
			return nil, fmt.Errorf("%w: the new home, peer site %s, does not serve repository %s to this site (%v): "+
				"promote it there and pair the sites the other way first (docs/replication-runbook.md); with force, "+
				"this site is demoted without asking it", httpx.ErrConflict, in.Peer, rc.HomeRepository(name), err)
		}
		d.home = nil
		d.unverified = true
		var superseded *int64
		if err := s.pool.QueryRow(ctx, `SELECT replication_superseded_epoch FROM repositories WHERE name = $1`, name).
			Scan(&superseded); err != nil {
			return nil, err
		}
		switch {
		case in.HomeEpoch > 0:
			d.homeEpoch = in.HomeEpoch
		case superseded != nil:
			d.homeEpoch = *superseded
		default:
			return nil, fmt.Errorf("%w: the new home, peer site %s, cannot be asked for its epoch of %s (%v), and it "+
				"never confirmed a promotion here: name its epoch with homeEpoch (-home-epoch; get-home there shows "+
				"it), which the replica refuses it below", httpx.ErrConflict, in.Peer, rc.HomeRepository(name), err)
		}
		warnings = append(warnings, fmt.Sprintf("the new home could not be asked (%v): the replica follows it once "+
			"it answers, at epoch %d or above", err, d.homeEpoch))
		if in.HomeEpoch > 0 {
			warnings = append(warnings, fmt.Sprintf("the epoch given (%d) could not be checked with the new home: if "+
				"it is above the new home's, the replica refuses the new home (diverged) and the new home refuses it "+
				"(epoch_superseded), until this site is demoted again with the right epoch (docs/replication-runbook.md)",
				in.HomeEpoch))
		}
	} else {
		d.homeEpoch = d.home.Repository.Epoch
		if in.HomeEpoch > 0 && in.HomeEpoch != d.homeEpoch {
			return nil, fmt.Errorf("%w: the new home, peer site %s, holds %s at epoch %d, not %d as given "+
				"(homeEpoch): check which site is the home; leave homeEpoch out while the new home can be asked",
				httpx.ErrConflict, in.Peer, rc.HomeRepository(name), d.homeEpoch, in.HomeEpoch)
		}
	}
	// The new home's cursor here, checked again in the demotion's transaction.
	if _, _, err := newHomeCursor(ctx, s.pool, name, in.Peer, in.Force); err != nil {
		return nil, err
	}
	if !rp.Fenced() {
		// Writes stop first, in a transaction of their own: one that waited for the fence's lock is refused, rather
		// than committed after the listing below.
		if _, err := s.fence(ctx, name, in.Peer, false, actor, ip); err != nil && !errors.Is(err, httpx.ErrConflict) {
			return nil, err
		} else if err != nil && rp.Replicated() {
			return nil, err
		}
		if rp, err = s.repos.Get(ctx, name); err != nil {
			return nil, err
		}
	}
	next := rp.Clone()
	next.Local.Replication = nil
	next.Local.Replica = rc
	if _, err := s.repos.Update(context.WithValue(ctx, changeKey{}, d), name, next); err != nil {
		return nil, err
	}
	res := &DemoteResult{Repository: name, NewHome: in.Peer, Unreplicated: d.listed, Warnings: append([]string{}, warnings...)}
	if d.noCursor {
		res.Warnings = append(res.Warnings, fmt.Sprintf("peer %s had no cursor here: no writes were listed as "+
			"divergence; the replica converges every path to its new home", in.Peer))
	}
	if d.listed > 0 {
		res.Warnings = append(res.Warnings, fmt.Sprintf("%d paths written here were never acknowledged by %s: they "+
			"are listed as divergence (unreplicated) and kept as they are until resolved", d.listed, in.Peer))
	}
	s.KickPuller()
	s.audit(ctx, audit.Entry{Actor: actor, Action: "replication.demote", Target: name, IP: ip, Success: true,
		Details: map[string]any{"newHome": in.Peer, "homeRepository": next.Local.Replica.HomeRepository(name),
			"unreplicated": d.listed, "force": in.Force, "noCursor": d.noCursor, "homeEpoch": d.homeEpoch,
			"homeEpochVerified": !d.unverified}})
	s.log.Warn("replication: repository demoted to a replica", "repository", name, "newHome", in.Peer,
		"unreplicated", d.listed, "by", actor)
	if res.Replica, err = s.Replica(ctx, name); err != nil {
		return nil, err
	}
	return res, nil
}
