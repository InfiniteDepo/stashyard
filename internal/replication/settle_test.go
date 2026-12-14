// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// oldHome is a peer site that answers a replica's tells about its promotion, and counts them by operation.
type oldHome struct {
	mu    sync.Mutex
	tells map[string]int
}

func (h *oldHome) count(op string) int {
	h.mu.Lock()
	defer h.mu.Unlock()
	return h.tells[op]
}

// promotionEnv makes the replica "mirror" of repository files at peer hq, an old home that takes every tell.
func promotionEnv(t *testing.T) (*env, *oldHome, *repo.Repository) {
	t.Helper()
	e := newEnv(t)
	e.svc.opts.AllowInsecureHTTP = true
	e.svc.opts.PullInterval, e.svc.opts.MaxBackoff = 20*time.Millisecond, 100*time.Millisecond
	h := &oldHome{tells: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		op := r.URL.Query().Get("promotion")
		h.mu.Lock()
		h.tells[op]++
		h.mu.Unlock()
		httpx.JSON(w, http.StatusConflict, ErrorBody{Error: "taken", Code: tellAnswers[op]})
	}))
	t.Cleanup(srv.Close)
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "hq", URL: srv.URL, Key: "syr_" + strings.Repeat("a", 40)},
		"test"); err != nil {
		t.Fatal(err)
	}
	r, err := e.repos.Create(ctx, &repo.Repository{Name: "mirror", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq", Repository: "files"}}})
	if err != nil {
		t.Fatal(err)
	}
	return e, h, r
}

// tellFor is the tell of a promotion of replica r, at the epoch it sets.
func (e *env) tellFor(r *repo.Repository) *PromotionTell {
	e.t.Helper()
	var epoch int64
	if err := e.pool.QueryRow(ctx, `SELECT greatest(r.replication_epoch, coalesce(x.home_epoch, 0)) + 1
		FROM repositories r LEFT JOIN replication_replicas x ON x.repository_id = r.id WHERE r.id = $1`, r.ID).
		Scan(&epoch); err != nil {
		e.t.Fatal(err)
	}
	return &PromotionTell{Peer: "hq", Repository: "files", UID: "00000000-0000-0000-0000-000000000001", Epoch: epoch}
}

// promote runs the promotion of replica r as Promote does once its old home was told of it (tell).
func (e *env) promote(r *repo.Repository, tell *PromotionTell) (*promotion, error) {
	p := &promotion{tell: tell}
	next := r.Clone()
	next.Local.Replica = nil
	next.Local.Replication = &repo.Replication{Enabled: true, Peers: []string{"hq"}}
	_, err := e.repos.UpdateFromHome(context.WithValue(ctx, changeKey{}, p), r.Name, next)
	return p, err
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for deadline := time.Now().Add(10 * time.Second); !cond(); time.Sleep(20 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

// TestPromotionCommitInFlight: a promotion whose transaction is still under way when its failure is handled (the
// connection broke during COMMIT) is never cancelled at its old home: its outcome is unknown (409, saying so) until
// the transaction ends. Here it then commits: the old home is never told it is cancelled.
func TestPromotionCommitInFlight(t *testing.T) {
	e, home, r := promotionEnv(t)
	captured, release := make(chan int64), make(chan struct{})
	e.svc.promoting = func(_ context.Context, txid int64) error {
		captured <- txid
		<-release
		return nil
	}
	tell := e.tellFor(r)
	done := make(chan error)
	go func() {
		_, err := e.promote(r, tell)
		done <- err
	}()
	txid := <-captured
	err := e.svc.abandonPromotion(ctx, r.ID, "mirror", tell, txid,
		errors.New("injected: the connection was lost during COMMIT"))
	if !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "not known yet") ||
		!strings.Contains(err.Error(), "still in progress") {
		t.Errorf("a promotion whose COMMIT is under way: %v", err)
	}
	close(release)
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if outcome, why := e.svc.promotionOutcome(ctx, r.ID, tell.Epoch, txid); outcome != outcomeCommitted {
		t.Fatalf("the promotion's outcome = %s %s", outcome, why)
	}
	time.Sleep(300 * time.Millisecond) // the check goes on in the background: it must not cancel either
	if n := home.count(tellCancel); n != 0 {
		t.Errorf("the old home was told %d times that a promotion that committed is cancelled", n)
	}
	var unsettled bool
	if err := e.pool.QueryRow(ctx, `SELECT coalesce(replication_promoted ? 'unsettled', false) FROM repositories
		WHERE id = $1`, r.ID).Scan(&unsettled); err != nil || unsettled {
		t.Errorf("a committed promotion recorded as unsettled: %v %v", unsettled, err)
	}
}

// TestPromotionFailedBeforeCommit: a promotion whose transaction failed between the capture of its id and its COMMIT
// (an injected failure) certainly did not commit: it is cancelled at the old home at once.
func TestPromotionFailedBeforeCommit(t *testing.T) {
	e, home, r := promotionEnv(t)
	e.svc.promoting = func(context.Context, int64) error { return errors.New("injected failure") }
	p, err := e.promote(r, e.tellFor(r))
	if err == nil || p.txid == 0 {
		t.Fatalf("the promotion = %v, txid %d", err, p.txid)
	}
	err = e.svc.abandonPromotion(ctx, r.ID, "mirror", p.tell, p.txid, err)
	if !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "told it is cancelled") {
		t.Errorf("a promotion that failed before its COMMIT: %v", err)
	}
	if n := home.count(tellCancel); n != 1 {
		t.Errorf("the old home was told %d times that the promotion is cancelled, want 1", n)
	}
}

// TestUnsettledPromotion: a promotion whose outcome stays unknown is recorded at the replica, shown in its status,
// blocks another promotion, and is checked again by the puller: once its transaction has ended without committing,
// it is cancelled at the old home and its record goes.
func TestUnsettledPromotion(t *testing.T) {
	e, home, r := promotionEnv(t)
	// Another transaction in progress stands for the promotion's: its COMMIT never comes back.
	conn, err := e.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var txid int64
	if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text::bigint`).Scan(&txid); err != nil {
		t.Fatal(err)
	}
	tell := e.tellFor(r)
	err = e.svc.abandonPromotion(ctx, r.ID, "mirror", tell, txid, errors.New("injected: connection lost"))
	if !errors.Is(err, httpx.ErrConflict) || !strings.Contains(err.Error(), "not known yet") {
		t.Fatalf("an unsettled promotion: %v", err)
	}
	// Recorded before the answer: another promotion is refused at once.
	st, err := e.svc.Replica(ctx, "mirror")
	if err != nil || st.UnsettledPromotion == nil {
		t.Fatalf("the replica right after the 409 = %+v %v", st, err)
	}
	if u := st.UnsettledPromotion; u.TxID != txid || u.Tell.Epoch != tell.Epoch || !strings.Contains(u.Error, "in progress") ||
		st.Promotable {
		b, _ := json.Marshal(st)
		t.Errorf("the replica's status = %s", b)
	}
	if _, err := e.svc.Promote(ctx, "mirror", PromoteInput{}, "admin", ""); !errors.Is(err, httpx.ErrConflict) ||
		!strings.Contains(err.Error(), "not known yet") {
		t.Errorf("promoting again while unsettled: %v", err)
	}
	e.svc.settlePromotions(ctx)
	if n := home.count(tellCancel); n != 0 {
		t.Fatalf("an unsettled promotion was cancelled %d times while its transaction was in progress", n)
	}
	if err := tx.Rollback(ctx); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "the puller settles the promotion", func() bool {
		e.svc.settlePromotions(ctx)
		st, err = e.svc.Replica(ctx, "mirror")
		return err == nil && st.UnsettledPromotion == nil
	})
	if n := home.count(tellCancel); n != 1 {
		t.Errorf("the old home was told %d times that the promotion is cancelled, want 1", n)
	}
}

// TestSettleLaterStops: the background check of an unsettled promotion stops, rather than retrying for good, once
// there is nothing to record it at: the repository was deleted, or is not a replica.
func TestSettleLaterStops(t *testing.T) {
	e, _, r := promotionEnv(t)
	plain := e.repo("plain", false)
	conn, err := e.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	tx, err := conn.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	var txid int64 // in progress throughout: the outcome stays unknown
	if err := tx.QueryRow(ctx, `SELECT pg_current_xact_id()::text::bigint`).Scan(&txid); err != nil {
		t.Fatal(err)
	}
	if err := e.repos.Delete(ctx, "mirror"); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		id   int64
		name string
	}{{r.ID, "mirror"}, {plain.ID, "plain"}} {
		done := make(chan struct{})
		go func() {
			e.svc.settleLater(ctx, c.id, c.name, &UnsettledPromotion{Tell: PromotionTell{Peer: "hq", Epoch: 2}, TxID: txid})
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(5 * time.Second):
			t.Fatalf("the check of an unsettled promotion of %s did not stop", c.name)
		}
	}
}
