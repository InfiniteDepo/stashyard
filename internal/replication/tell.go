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
			fenced              bool
			own                 int64
			superseded, pending *int64
			pendingPeer         string
			fencedFor           string
		)
		if err := tx.QueryRow(ctx, `SELECT replication_fenced_at IS NOT NULL, replication_epoch,
				replication_superseded_epoch, replication_pending_epoch, coalesce(replication_pending_peer, ''),
				coalesce(replication_fenced_for, '')
			FROM repositories WHERE id = $1 FOR UPDATE`, g.ID).
			Scan(&fenced, &own, &superseded, &pending, &pendingPeer, &fencedFor); err != nil {
			return err
		}
		code, msg, cancelled = CodePromotionRefused, "", false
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

// promotionCommitted reports whether the promotion of a replica (repository id) to epoch committed: a failure may
// come after the commit (its answer was lost).
func (s *Service) promotionCommitted(ctx context.Context, id, epoch int64) (bool, error) {
	ctx, cancel := bg(ctx)
	defer cancel()
	var committed bool
	err := s.pool.QueryRow(ctx, `SELECT replication_home IS NULL AND replication_epoch = $2 FROM repositories
		WHERE id = $1`, id, epoch).Scan(&committed)
	return committed, err
}

// abandonPromotion cancels the pending promotion of a replica that failed after its old home was told of it, and
// returns the error to answer: 409, saying what the home was told and how to recover; nil if the promotion
// committed after all.
func (s *Service) abandonPromotion(ctx context.Context, id int64, name string, t *PromotionTell, cause error) error {
	committed, err := s.promotionCommitted(ctx, id, t.Epoch)
	if err != nil {
		return fmt.Errorf("%w: the promotion of %s failed (%v), and whether it committed cannot be read (%v). Its old "+
			"home, peer site %s, was told it was pending at epoch %d, and stays fenced: check here whether %s is a "+
			"home now (stashyard admin replication get-home %s); if it is not, promote again, or cancel the pending "+
			"promotion at the old home (docs/replication-runbook.md)", httpx.ErrConflict, name, cause, err, t.Peer,
			t.Epoch, name, name)
	}
	if committed {
		return nil
	}
	cctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), docTimeout)
	defer cancel()
	if err := s.sendTell(cctx, t, tellCancel); err != nil {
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

// forWhom names the peer a repository is fenced for.
func forWhom(peer string) string {
	if peer == "" {
		return "no peer"
	}
	return "peer " + peer
}
