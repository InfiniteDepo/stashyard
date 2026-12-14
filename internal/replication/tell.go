// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// A promotion without force tells the old home about itself in two phases, so that the old home can never be
// unfenced once the promotion has committed, and a promotion that fails never leaves the old home unable to be
// unfenced:
//
//  1. pending: before the promotion commits, the promoting site tells the home the epoch it will set. The home,
//     fenced, records it (replication_pending_epoch) and is not unfenced while it is pending.
//  2. confirm: once the promotion has committed, the promoting site confirms it, retrying until the home answers
//     (HomeStatus.Tell shows how far it got). Only then does the home record the epoch as superseding its own
//     (replication_superseded_epoch), which no unfence overrides. If the promotion fails instead, the promoting
//     site cancels the pending entry.
//
// A pending entry that is neither confirmed nor cancelled (the promoting site was lost, or cannot reach the home) is
// cancelled at the home by an administrator who names its epoch, once it is older than PendingPromotionTimeout
// (UnfenceInput.CancelPending): having checked that the promoting site did not promote.
//
// Tells are feed requests at the promotion's epoch, with promotion=pending, confirm or cancel. The home answers each
// with 409: promotion_pending (recorded), epoch_superseded (confirmed), promotion_cancelled, or promotion_refused.

// Tell operations.
const (
	tellPending = "pending"
	tellConfirm = "confirm"
	tellCancel  = "cancel"
)

// PendingPromotionTimeout is how old a pending promotion must be before an administrator may cancel it at the home:
// longer than any promotion takes to commit and be confirmed while both sites can reach each other.
const PendingPromotionTimeout = 5 * time.Minute

// tellAnswers is the code the home answers each tell with when it takes it.
var tellAnswers = map[string]string{tellPending: CodePromotionPending, tellConfirm: CodeEpochSuperseded,
	tellCancel: CodePromotionCancelled}

// PromotionTell is a promotion as the site promoted tells its old home of it.
type PromotionTell struct {
	// Peer is the old home; Repository and UID name the repository there.
	Peer       string `json:"peer"`
	Repository string `json:"repository"`
	UID        string `json:"uid"`
	// Epoch is the epoch the promotion set.
	Epoch int64 `json:"epoch"`
	// Confirmed is set once the old home has recorded the promotion as superseding it.
	Confirmed bool `json:"confirmed"`
	// Refused is set if the old home refused the confirmation (Error says why): the promotion was cancelled there, and
	// it may have been unfenced and taken writes.
	Refused bool `json:"refused,omitempty"`
	// Attempts counts the confirmations that failed; Error is the last failure.
	Attempts int    `json:"attempts,omitempty"`
	Error    string `json:"error,omitempty"`
	// Resolved is set, with Confirmed, when the confirmation never got through but is no longer needed: the old home
	// follows this site's repository as a replica (it was demoted). It says how that was seen.
	Resolved string `json:"resolved,omitempty"`
}

// PendingPromotion is a promotion a peer told this site, its home, it is about to commit, and has neither confirmed
// nor cancelled.
type PendingPromotion struct {
	Peer  string    `json:"peer"`
	Epoch int64     `json:"epoch"`
	Since time.Time `json:"since"`
	// CancellableAt is when an administrator may cancel it here (UnfenceInput.CancelPending).
	CancellableAt time.Time `json:"cancellableAt"`
}

// errTellRefused is a tell the home refused.
type errTellRefused struct{ msg string }

func (e *errTellRefused) Error() string { return "it refused: " + e.msg }

// receiveTell takes a peer's tell about its promotion of the repository at epoch (op is pending, confirm or cancel).
func (s *Service) receiveTell(w http.ResponseWriter, r *http.Request, c *call, g *grantedRepo, op string, epoch int64) {
	if g.Deleted {
		s.fail(w, c, http.StatusConflict, CodePromotionRefused, "repository "+g.Name+" was deleted here")
		return
	}
	ctx, cancel := bg(r.Context())
	defer cancel()
	peer := c.key.Peer
	var (
		code, msg string
		cancelled bool // a pending promotion was cancelled (not: there was nothing to cancel)
	)
	err := db.Tx(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			fenced, replica     bool
			own                 int64
			superseded, pending *int64
			pendingPeer         string
			fencedFor           string
		)
		if err := tx.QueryRow(ctx, `SELECT replication_fenced_at IS NOT NULL, replication_epoch,
				replication_superseded_epoch, replication_pending_epoch, coalesce(replication_pending_peer, ''),
				coalesce(replication_fenced_for, ''), replication_home IS NOT NULL
			FROM repositories WHERE id = $1 FOR UPDATE`, g.ID).
			Scan(&fenced, &own, &superseded, &pending, &pendingPeer, &fencedFor, &replica); err != nil {
			return err
		}
		code, msg, cancelled = CodePromotionRefused, "", false
		if replica {
			// Demoted since the request found it: it no longer serves the repository, as if it had not found it.
			code = CodeNotFound
			return nil
		}
		refuse := func(format string, args ...any) error {
			msg = fmt.Sprintf(format, args...)
			return nil
		}
		switch op {
		case tellPending:
			switch {
			case epoch <= own:
				return refuse("the promotion's epoch %d is not above this site's %d", epoch, own)
			case !fenced:
				return refuse("%s is not fenced here: fence it before promoting a replica", g.Name)
			case fencedFor != peer:
				return refuse("%s is fenced here for the promotion of %s, not of peer %s: fence it for that peer "+
					"(stashyard admin replication fence %s -peer %s)", g.Name, forWhom(fencedFor), peer, g.Name, peer)
			case superseded != nil:
				return refuse("%s was superseded at epoch %d already", g.Name, *superseded)
			case pending != nil && pendingPeer != peer:
				return refuse("a promotion of peer %s at epoch %d is pending here", pendingPeer, *pending)
			}
			if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_pending_epoch = $2,
				replication_pending_peer = $3, replication_pending_at = now() WHERE id = $1`, g.ID, epoch, peer); err != nil {
				return err
			}
			code = CodePromotionPending
		case tellConfirm:
			switch {
			case superseded != nil && *superseded >= epoch && fencedFor == peer:
				code = CodeEpochSuperseded // confirmed already
				return nil
			case !fenced || fencedFor != peer:
				return refuse("%s is not fenced here for the promotion of peer %s", g.Name, peer)
			case pending == nil || *pending != epoch || pendingPeer != peer:
				return refuse("no promotion of peer %s at epoch %d is pending here: it was cancelled at this site, "+
					"which may have been unfenced and taken writes since; fence %s here and demote it to a replica of "+
					"the promoted site", peer, epoch, g.Name)
			}
			if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_superseded_epoch = $2,
					replication_pending_epoch = NULL, replication_pending_peer = NULL, replication_pending_at = NULL
				WHERE id = $1`, g.ID, epoch); err != nil {
				return err
			}
			code = CodeEpochSuperseded
		case tellCancel:
			switch {
			case superseded != nil && *superseded >= epoch:
				return refuse("the promotion at epoch %d was confirmed here: it cannot be cancelled", epoch)
			case pending != nil && pendingPeer != peer:
				// Only the peer whose promotion is pending can cancel it; another peer has nothing to cancel here.
				return refuse("the promotion pending here is peer %s's, not peer %s's: it can be cancelled only by "+
					"that peer, or here by an administrator", pendingPeer, peer)
			case pending != nil && *pending == epoch:
				if _, err := tx.Exec(ctx, `UPDATE repositories SET replication_pending_epoch = NULL,
					replication_pending_peer = NULL, replication_pending_at = NULL WHERE id = $1`, g.ID); err != nil {
					return err
				}
				cancelled = true
			}
			code = CodePromotionCancelled
		}
		return nil
	})
	if err != nil {
		httpx.Error(w, s.log, err)
		return
	}
	details := map[string]any{"epoch": g.Epoch, "peerEpoch": epoch, "promotion": op}
	if msg != "" {
		details["refused"] = msg
	}
	if code == CodePromotionCancelled && !cancelled {
		details["nothingToCancel"] = true
	}
	action := map[string]string{tellPending: "replication.promotion.pending", tellConfirm: "replication.epoch.superseded",
		tellCancel: "replication.promotion.cancel"}[op]
	s.audit(ctx, audit.Entry{Actor: "peer:" + peer, Action: action, Target: g.Name, IP: s.opts.ClientIP(r),
		Success: code != CodePromotionRefused, Details: details})
	if code == CodeNotFound {
		s.notFound(w, c, "repository "+g.Name)
		return
	}
	switch code {
	case CodePromotionPending:
		s.log.Warn("replication: a peer is promoting its replica of this repository; it stays fenced until the peer "+
			"confirms or cancels", "repository", g.Name, "peer", peer, "epoch", epoch)
		s.fail(w, c, http.StatusConflict, code, fmt.Sprintf("recorded: %s stays fenced here until peer %s confirms or "+
			"cancels its promotion at epoch %d", g.Name, peer, epoch))
	case CodeEpochSuperseded:
		s.log.Error("replication: another site was promoted to be the home of this repository; demote this one to a "+
			"replica of it (docs/replication-runbook.md)", "repository", g.Name, "peer", peer, "epoch", g.Epoch,
			"peerEpoch", epoch)
		s.superseded(w, c, g, epoch)
	case CodePromotionCancelled:
		answer := fmt.Sprintf("cancelled: no promotion of peer %s at epoch %d is pending here any more", peer, epoch)
		if cancelled {
			s.log.Info("replication: a peer cancelled its promotion of this repository", "repository", g.Name,
				"peer", peer, "epoch", epoch)
		} else {
			answer = fmt.Sprintf("nothing to cancel: no promotion of peer %s at epoch %d is pending here", peer, epoch)
		}
		s.fail(w, c, http.StatusConflict, code, answer)
	default:
		s.log.Warn("replication: refused a peer's tell about a promotion", "repository", g.Name, "peer", peer,
			"promotion", op, "epoch", epoch, "reason", msg)
		s.fail(w, c, http.StatusConflict, code, msg)
	}
}

// sendTell tells a promotion's old home op (pending, confirm or cancel) about it.
func (s *Service) sendTell(ctx context.Context, t *PromotionTell, op string) error {
	c, err := s.peerClient(ctx, t.Peer)
	if err != nil {
		return err
	}
	_, err = c.feed(ctx, t.Repository, feedArgs{uid: t.UID, epoch: t.Epoch, promotion: op, limit: 1})
	var pe *PeerError
	switch {
	case errors.As(err, &pe) && pe.Code == tellAnswers[op]:
		return nil
	case errors.As(err, &pe) && pe.Code == CodePromotionRefused:
		return &errTellRefused{msg: pe.Message}
	case err == nil:
		return errors.New("it answered with its feed: it did not take the tell")
	}
	return err
}

// confirmTell confirms a committed promotion (repository id) to its old home once, and records the outcome. A
// confirmation recorded already (the puller and the promotion may both try) is never undone.
func (s *Service) confirmTell(ctx context.Context, id int64, name string, t *PromotionTell) error {
	err := s.sendTell(ctx, t, tellConfirm)
	var refused *errTellRefused
	switch {
	case err == nil:
		t.Confirmed, t.Error = true, ""
	case errors.As(err, &refused):
		t.Refused, t.Error = true, refused.msg
	default:
		t.Attempts++
		t.Error = err.Error()
		// The old home may have been demoted to a replica of this site meanwhile: it then no longer serves the
		// repository, and needs no confirmation.
		if follows, ferr := s.oldHomeFollows(ctx, id, t.Peer); ferr != nil {
			s.log.Warn("replication: check whether the old home follows this site", "repository", name, "err", ferr)
		} else if follows {
			t.Confirmed, t.Resolved = true, fmt.Sprintf("peer %s follows this site's repository as a replica (it "+
				"was demoted); the confirmation is no longer needed", t.Peer)
			err = nil
		}
	}
	b, _ := json.Marshal(t)
	uctx, cancel := bg(ctx)
	defer cancel()
	if _, uerr := s.pool.Exec(uctx, `UPDATE repositories SET replication_promoted = jsonb_set(replication_promoted,
			'{tell}', $2::jsonb)
		WHERE id = $1 AND replication_home IS NULL AND replication_promoted ? 'tell'
		  AND replication_promoted->'tell'->>'confirmed' = 'false'`, id, string(b)); uerr != nil {
		s.log.Warn("replication: record a promotion's confirmation", "repository", name, "err", uerr)
	}
	switch {
	case err == nil && t.Resolved != "":
		s.audit(uctx, audit.Entry{Actor: "system", Action: "replication.promotion.confirm", Target: name, Success: true,
			Details: map[string]any{"oldHome": t.Peer, "epoch": t.Epoch, "resolved": t.Resolved}})
		s.log.Info("replication: the old home follows this site as a replica: its confirmation of the promotion is "+
			"no longer needed", "repository", name, "oldHome", t.Peer, "epoch", t.Epoch)
	case err == nil:
		s.audit(uctx, audit.Entry{Actor: "system", Action: "replication.promotion.confirm", Target: name, Success: true,
			Details: map[string]any{"oldHome": t.Peer, "epoch": t.Epoch}})
		s.log.Info("replication: the old home confirmed the promotion", "repository", name, "oldHome", t.Peer,
			"epoch", t.Epoch)
	case refused != nil:
		s.audit(uctx, audit.Entry{Actor: "system", Action: "replication.promotion.confirm", Target: name,
			Details: map[string]any{"oldHome": t.Peer, "epoch": t.Epoch, "refused": refused.msg}})
		s.log.Error("replication: the old home refused to confirm the promotion: it may be writable; fence it there "+
			"and demote it to a replica of this site (docs/replication-runbook.md)", "repository", name,
			"oldHome", t.Peer, "epoch", t.Epoch, "reason", refused.msg)
	default:
		s.log.Warn("replication: the old home could not be told the promotion committed; retrying", "repository", name,
			"oldHome", t.Peer, "epoch", t.Epoch, "err", err)
	}
	return err
}

// oldHomeFollows reports whether peer, the old home of a promoted repository (id), follows the repository from this
// site as a replica: it holds a cursor in its feed, made when it started replicating it (a snapshot), as a home
// demoted to a replica of this site does.
func (s *Service) oldHomeFollows(ctx context.Context, id int64, peer string) (bool, error) {
	ctx, cancel := bg(ctx)
	defer cancel()
	var follows bool
	err := s.pool.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM replication_peer_cursors c
			JOIN replication_peers p ON p.id = c.peer_id JOIN repositories r ON r.uid = c.repository_uid
		WHERE r.id = $1 AND p.name = $2)`, id, peer).Scan(&follows)
	return follows, err
}

// confirmPromotions retries the confirmations of committed promotions their old home has not had yet, each after a
// backoff. The puller calls it.
func (s *Service) confirmPromotions(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, replication_promoted->'tell' FROM repositories
		WHERE replication_home IS NULL AND replication_promoted->'tell'->>'confirmed' = 'false'
		  AND coalesce(replication_promoted->'tell'->>'refused', 'false') <> 'true'`)
	if err != nil {
		s.log.Warn("replication: list unconfirmed promotions", "err", err)
		return
	}
	type unconfirmed struct {
		id   int64
		name string
		t    PromotionTell
	}
	var list []unconfirmed
	var u unconfirmed
	if _, err := pgx.ForEachRow(rows, []any{&u.id, &u.name, &u.t}, func() error {
		list = append(list, u)
		return nil
	}); err != nil {
		s.log.Warn("replication: list unconfirmed promotions", "err", err)
		return
	}
	// A refusal is not retried; but once the old home follows this site as a replica, it was demoted as the
	// refusal said to do, and the promotion needs no confirmation any more.
	if tag, err := s.pool.Exec(ctx, `UPDATE repositories r SET replication_promoted = jsonb_set(r.replication_promoted,
			'{tell}', r.replication_promoted->'tell' || jsonb_build_object('confirmed', true, 'resolved',
				'peer ' || (r.replication_promoted->'tell'->>'peer') || ' follows this site''s repository as a ' ||
				'replica (it was demoted after refusing the confirmation); the confirmation is no longer needed'))
		WHERE r.replication_home IS NULL AND r.replication_promoted->'tell'->>'confirmed' = 'false'
		  AND r.replication_promoted->'tell'->>'refused' = 'true'
		  AND EXISTS (SELECT 1 FROM replication_peer_cursors c JOIN replication_peers p ON p.id = c.peer_id
			WHERE c.repository_uid = r.uid AND p.name = r.replication_promoted->'tell'->>'peer')`); err != nil {
		s.log.Warn("replication: resolve refused confirmations", "err", err)
	} else if tag.RowsAffected() > 0 {
		s.log.Info("replication: old homes that refused a confirmation follow this site now: resolved",
			"promotions", tag.RowsAffected())
	}
	now := time.Now()
	for _, u := range list {
		s.pull.mu.Lock()
		next, wait := s.pull.confirmAt[u.id]
		s.pull.mu.Unlock()
		if wait && now.Before(next) {
			continue
		}
		err := s.confirmTell(ctx, u.id, u.name, &u.t)
		s.pull.mu.Lock()
		if err != nil {
			s.pull.confirmAt[u.id] = time.Now().Add(min(s.opts.PullInterval<<min(u.t.Attempts, 20), s.opts.MaxBackoff))
		} else {
			delete(s.pull.confirmAt, u.id)
		}
		s.pull.mu.Unlock()
	}
}

// Outcomes of a promotion whose transaction failed (promotionOutcome).
const (
	outcomeCommitted = "committed"
	outcomeAborted   = "aborted"
	outcomeUnknown   = "unknown"
)

// UnsettledPromotion is a promotion of a replica whose transaction failed after its old home was told it is pending,
// in a way that leaves open whether it committed (its COMMIT was under way when the database connection broke).
// Until it is settled, the replica's repository records it (replication_promoted.unsettled), and the puller checks
// it again: a promotion that committed is confirmed to the old home as usual (the repository is a home then); one
// that did not is cancelled there.
type UnsettledPromotion struct {
	Tell PromotionTell `json:"tell"`
	// TxID is the promotion's transaction (pg_current_xact_id), 0 if it failed before the promotion was made.
	TxID  int64     `json:"txid"`
	Since time.Time `json:"since"`
	// Error is why the outcome is not known, as last checked.
	Error string `json:"error"`
}

// promotionOutcome reports whether the promotion of a replica (repository id) to epoch, made by transaction txid
// (0: no attempt got as far as making it), committed. The transaction's status (pg_xact_status) is certain once
// it has ended, whatever connection asks; and the repository must agree with it: promoted at that epoch if it
// committed, still a replica if not. Anything else (still in progress, a status the database no longer keeps, a
// database that cannot be asked) is unknown, with the reason; a promotion is never taken as not committed then.
func (s *Service) promotionOutcome(ctx context.Context, id, epoch, txid int64) (string, string) {
	ctx, cancel := bg(ctx)
	defer cancel()
	var (
		status   *string
		promoted bool
	)
	err := s.pool.QueryRow(ctx, `SELECT CASE WHEN $3 = 0 THEN 'aborted' ELSE pg_xact_status($3::text::xid8) END,
			replication_home IS NULL AND replication_epoch = $2
		FROM repositories WHERE id = $1`, id, epoch, txid).Scan(&status, &promoted)
	switch {
	case err != nil:
		return outcomeUnknown, fmt.Sprintf("its transaction's status cannot be read: %v", err)
	case status == nil:
		return outcomeUnknown, fmt.Sprintf("the database no longer knows the status of its transaction %d", txid)
	case *status == "committed" && promoted:
		return outcomeCommitted, ""
	case *status == "aborted" && !promoted:
		return outcomeAborted, ""
	case *status == "in progress":
		return outcomeUnknown, fmt.Sprintf("its transaction %d is still in progress (its COMMIT may be under way)", txid)
	}
	return outcomeUnknown, fmt.Sprintf("its transaction %d is %s, but the repository is %s", txid, *status,
		map[bool]string{true: "promoted", false: "still a replica"}[promoted])
}

// abandonPromotion settles the promotion of a replica that failed (cause) after its old home was told of it, and
// returns the error to answer: nil if it committed after all; else 409, saying what the home was told and how to
// recover. One that certainly did not commit is cancelled at the old home. One whose outcome is not known is never
// cancelled: it is recorded as unsettled, and checked again until it is known (settlePromotions).
func (s *Service) abandonPromotion(ctx context.Context, id int64, name string, t *PromotionTell, txid int64,
	cause error) error {
	outcome, why := s.promotionOutcome(ctx, id, t.Epoch, txid)
	// A COMMIT under way ends within moments: look again a few times before calling it unknown.
	for i := 1; outcome == outcomeUnknown && i <= 4 && ctx.Err() == nil; i++ {
		select {
		case <-ctx.Done():
		case <-time.After(time.Duration(i) * 200 * time.Millisecond):
		}
		outcome, why = s.promotionOutcome(ctx, id, t.Epoch, txid)
	}
	switch outcome {
	case outcomeCommitted:
		return nil
	case outcomeUnknown:
		u := &UnsettledPromotion{Tell: *t, TxID: txid, Since: time.Now().UTC(), Error: why}
		// Recorded before answering, so that another promotion of the replica is refused at once; if it cannot be
		// recorded yet (the promotion's transaction still holds the repository, or the database does not answer),
		// it is recorded, or settled, in the background.
		rctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Second)
		stopped, err := s.recordUnsettled(rctx, id, u)
		cancel()
		switch {
		case err != nil:
			go s.settleLater(context.WithoutCancel(ctx), id, name, u)
		case stopped != "":
			s.log.Warn("replication: an unsettled promotion is not recorded", "repository", name, "reason", stopped)
		}
		s.log.Error("replication: a failed promotion may have committed; checking until it is known", "repository",
			name, "oldHome", t.Peer, "epoch", t.Epoch, "txid", txid, "reason", why, "err", cause)
		return fmt.Errorf("%w: the promotion of %s failed (%v), and whether it committed is not known yet: %s. Its "+
			"old home, peer site %s, was told it is pending at epoch %d, and stays fenced. This site keeps checking: "+
			"if the promotion committed, %s becomes a home here and the old home is told so; if not, the old home is "+
			"told it is cancelled. Until then, do not promote again or cancel it at the old home: stashyard admin "+
			"replication get-replica %s shows it (unsettledPromotion), get-home %s once it committed "+
			"(docs/replication-runbook.md)", httpx.ErrConflict, name, cause, why, t.Peer, t.Epoch, name, name, name)
	}
	if err := s.cancelTell(ctx, t); err != nil {
		s.log.Error("replication: a failed promotion could not be cancelled at the old home: it stays fenced",
			"repository", name, "oldHome", t.Peer, "epoch", t.Epoch, "err", err)
		return fmt.Errorf("%w: the promotion of %s failed (%v), after its old home, peer site %s, was told it was "+
			"pending at epoch %d; the old home could not be told it is cancelled (%v), so it stays fenced and cannot "+
			"be unfenced. Promote again, or, to keep this site a replica, cancel it at the old home once %s have "+
			"passed (stashyard admin replication unfence %s -force -cancel-pending %d; docs/replication-runbook.md)",
			httpx.ErrConflict, name, cause, t.Peer, t.Epoch, err, PendingPromotionTimeout, t.Repository, t.Epoch)
	}
	s.log.Warn("replication: a failed promotion was cancelled at the old home", "repository", name,
		"oldHome", t.Peer, "epoch", t.Epoch, "err", cause)
	return fmt.Errorf("%w: the promotion of %s failed (%v); its old home, peer site %s, had been told it was pending "+
		"at epoch %d, and was told it is cancelled: it stays fenced. Promote again, or unfence it there to abort the "+
		"switchover", httpx.ErrConflict, name, cause, t.Peer, t.Epoch)
}

// cancelTell tells a promotion's old home that it is cancelled, detached from ctx's end.
func (s *Service) cancelTell(ctx context.Context, t *PromotionTell) error {
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), docTimeout)
	defer cancel()
	return s.sendTell(cctx, t, tellCancel)
}

// settleLater records an unsettled promotion of a replica (repository id) and checks it again with a backoff, until
// it is settled, recorded (the puller then takes over: settlePromotions), or there is nothing to record: the
// repository was deleted, or is no longer a replica (and not by this promotion), which it logs and audits. It runs
// detached from the request that promoted (ctx carries no cancellation): the database may not answer at first.
func (s *Service) settleLater(ctx context.Context, id int64, name string, u *UnsettledPromotion) {
	for attempt := 0; ; attempt++ {
		if attempt > 0 {
			time.Sleep(min(s.opts.PullInterval<<min(attempt, 20), s.opts.MaxBackoff))
		}
		if s.settle(ctx, id, name, u) {
			return
		}
		wctx, cancel := context.WithTimeout(ctx, docTimeout)
		stopped, err := s.recordUnsettled(wctx, id, u)
		cancel()
		if err != nil {
			continue
		}
		if stopped != "" {
			s.log.Warn("replication: stopped checking an unsettled promotion", "repository", name,
				"oldHome", u.Tell.Peer, "epoch", u.Tell.Epoch, "reason", stopped)
			actx, cancel := bg(ctx)
			s.audit(actx, audit.Entry{Actor: "system", Action: "replication.promotion.unsettled", Target: name,
				Details: map[string]any{"oldHome": u.Tell.Peer, "epoch": u.Tell.Epoch, "stopped": stopped}})
			cancel()
		}
		return
	}
}

// recordUnsettled records an unsettled promotion at its replica (repository id), or updates the record. It returns
// "" once recorded, else why there is nothing to record: the repository was deleted, or it is no longer a replica
// (a promotion that committed meanwhile, or another change), or it records something else. An error means the
// database could not be asked: try again.
func (s *Service) recordUnsettled(ctx context.Context, id int64, u *UnsettledPromotion) (string, error) {
	b, _ := json.Marshal(u)
	tag, err := s.pool.Exec(ctx, `UPDATE repositories SET replication_promoted = jsonb_build_object('unsettled',
			$2::jsonb)
		WHERE id = $1 AND replication_home IS NOT NULL
		  AND (replication_promoted IS NULL OR replication_promoted ? 'unsettled')`, id, string(b))
	if err != nil {
		return "", err
	}
	if tag.RowsAffected() == 1 {
		return "", nil
	}
	var replica bool
	err = s.pool.QueryRow(ctx, `SELECT replication_home IS NOT NULL FROM repositories WHERE id = $1`, id).Scan(&replica)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		return "the repository was deleted", nil
	case err != nil:
		return "", err
	case !replica:
		return "the repository is no longer a replica", nil
	}
	return "the repository records another promotion", nil
}

// settle checks an unsettled promotion of a replica (repository id) once: if it committed, there is nothing more to
// do here (confirmPromotions tells the old home); if it did not, it is cancelled at the old home and its record
// removed. It reports whether the promotion is settled; if not, its record says why, as far as it can be written.
func (s *Service) settle(ctx context.Context, id int64, name string, u *UnsettledPromotion) bool {
	outcome, why := s.promotionOutcome(ctx, id, u.Tell.Epoch, u.TxID)
	uctx, cancel := bg(ctx)
	defer cancel()
	switch outcome {
	case outcomeCommitted:
		s.log.Info("replication: a promotion whose outcome was unknown committed", "repository", name,
			"oldHome", u.Tell.Peer, "epoch", u.Tell.Epoch)
		return true
	case outcomeAborted:
		if err := s.cancelTell(ctx, &u.Tell); err != nil {
			why = fmt.Sprintf("it did not commit, and its old home could not be told it is cancelled yet: %v", err)
			break
		}
		if _, err := s.pool.Exec(uctx, `UPDATE repositories SET replication_promoted = NULL
			WHERE id = $1 AND replication_promoted ? 'unsettled'`, id); err != nil {
			why = fmt.Sprintf("it did not commit, and was cancelled at its old home; its record here could not be "+
				"removed: %v", err)
			break
		}
		s.audit(uctx, audit.Entry{Actor: "system", Action: "replication.promotion.cancel", Target: name, Success: true,
			Details: map[string]any{"oldHome": u.Tell.Peer, "epoch": u.Tell.Epoch, "unsettledSince": u.Since}})
		s.log.Warn("replication: a promotion whose outcome was unknown did not commit; cancelled at the old home",
			"repository", name, "oldHome", u.Tell.Peer, "epoch", u.Tell.Epoch)
		return true
	}
	u.Error = why
	b, _ := json.Marshal(u)
	if _, err := s.pool.Exec(uctx, `UPDATE repositories SET replication_promoted = jsonb_build_object('unsettled',
			$2::jsonb)
		WHERE id = $1 AND replication_promoted ? 'unsettled'`, id, string(b)); err != nil {
		s.log.Warn("replication: record an unsettled promotion", "repository", name, "err", err)
	}
	return false
}

// settlePromotions checks again the unsettled promotions of this site's replicas, each after a backoff. The puller
// calls it.
func (s *Service) settlePromotions(ctx context.Context) {
	rows, err := s.pool.Query(ctx, `SELECT id, name, replication_promoted->'unsettled' FROM repositories
		WHERE replication_home IS NOT NULL AND replication_promoted ? 'unsettled'`)
	if err != nil {
		s.log.Warn("replication: list unsettled promotions", "err", err)
		return
	}
	type unsettled struct {
		id   int64
		name string
		u    UnsettledPromotion
	}
	var list []unsettled
	var u unsettled
	if _, err := pgx.ForEachRow(rows, []any{&u.id, &u.name, &u.u}, func() error {
		list = append(list, u)
		return nil
	}); err != nil {
		s.log.Warn("replication: list unsettled promotions", "err", err)
		return
	}
	now := time.Now()
	for _, u := range list {
		s.pull.mu.Lock()
		next, wait := s.pull.confirmAt[u.id]
		attempt := s.pull.settleTries[u.id]
		s.pull.mu.Unlock()
		if wait && now.Before(next) {
			continue
		}
		settled := s.settle(ctx, u.id, u.name, &u.u)
		s.pull.mu.Lock()
		if settled {
			delete(s.pull.confirmAt, u.id)
			delete(s.pull.settleTries, u.id)
		} else {
			s.pull.settleTries[u.id] = attempt + 1
			s.pull.confirmAt[u.id] = time.Now().Add(min(s.opts.PullInterval<<min(attempt, 20), s.opts.MaxBackoff))
		}
		s.pull.mu.Unlock()
	}
}

// forWhom names the peer a repository is fenced for.
func forWhom(peer string) string {
	if peer == "" {
		return "no peer"
	}
	return "peer " + peer
}
