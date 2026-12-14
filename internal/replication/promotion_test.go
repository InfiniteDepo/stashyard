// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// A replica refuses a home whose repository is at a lower epoch than it has seen: that home was superseded by the
// promotion of another site, and nothing it serves may be applied (split brain). An equal or higher epoch is taken.
func TestCheckEpochRefusesASupersededHome(t *testing.T) {
	s := &Service{}
	row := &replicaRow{name: "mirror", homeRepo: "files", homeEpoch: 3}
	err := s.checkEpoch(context.Background(), row, RepositoryRef{Name: "files", Epoch: 2})
	if !errors.Is(err, errDiverged) || !strings.Contains(err.Error(), "epoch 2, below epoch 3") {
		t.Fatalf("a home at a lower epoch: %v", err)
	}
	if row.homeEpoch != 3 {
		t.Errorf("the epoch seen went back to %d", row.homeEpoch)
	}
	// The same epoch, not fenced, as seen before: nothing to record (no database needed).
	if err := s.checkEpoch(context.Background(), row, RepositoryRef{Name: "files", Epoch: 3}); err != nil {
		t.Fatalf("the same epoch: %v", err)
	}
}

// replicaRepo creates a generic replica of repository files at peer hq.
func (e *env) replicaRepo(name string) *repo.Repository {
	e.t.Helper()
	if _, err := e.svc.CreatePeer(ctx, PeerInput{Name: "hq", URL: "https://registry.example.org",
		Key: "syr_" + strings.Repeat("a", 40)}, "test"); err != nil && !errors.Is(err, httpx.ErrConflict) {
		e.t.Fatal(err)
	}
	r, err := e.repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{Replica: &repo.Replica{Peer: "hq", Repository: "files"}}})
	if err != nil {
		e.t.Fatal(err)
	}
	return r
}

// TestConvergeCheck: the puller's change to a path is refused in the transaction that would apply it when an
// administrator kept the replica's version, or an unreplicated write parks the path; and the check holds the path's
// lock, which a resolution of the path's divergence waits for. A resolution committed after the puller's first look
// can therefore never be overwritten.
func TestConvergeCheck(t *testing.T) {
	e := newEnv(t)
	r := e.replicaRepo("mirror")
	kept := e.put(r, "kept.txt", "mine")
	e.put(r, "parked.txt", "old home's")
	if _, err := e.pool.Exec(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, home_digest,
			local_digest, resolved_at, resolved_by, resolution)
		VALUES ($1, 'kept.txt', 'unreplicated', 'sha256:home', $2, now(), 'admin', 'replica'),
			($1, 'parked.txt', 'unreplicated', NULL, NULL, NULL, NULL, NULL),
			($1, 'locked.txt', 'held', NULL, NULL, NULL, NULL, NULL)`, r.ID, kept.Digest); err != nil {
		t.Fatal(err)
	}
	apply := func(path, homeDigest string) error {
		_, err := e.arts.ApplyDelete(ctx, r.ID, path, 0, "test",
			artifact.ApplyOptions{Check: e.svc.convergeCheck(r.ID, path, homeDigest)})
		return err
	}
	if err := apply("kept.txt", "sha256:home"); !errors.Is(err, errPathKept) {
		t.Errorf("converging a kept path: %v", err)
	}
	if err := apply("parked.txt", ""); !errors.Is(err, errPathParked) {
		t.Errorf("converging a parked path: %v", err)
	}
	for _, p := range []string{"kept.txt", "parked.txt"} {
		if _, err := e.arts.Get(ctx, r.ID, p); err != nil {
			t.Errorf("%s: %v", p, err)
		}
	}
	// A kept version whose home changed since converges.
	if err := apply("kept.txt", "sha256:newer"); err != nil {
		t.Errorf("converging a kept path the home changed: %v", err)
	}

	// The path's lock orders a resolution with converging the path.
	var id int64
	if err := e.pool.QueryRow(ctx, `SELECT id FROM replication_divergence WHERE path = 'locked.txt'`).Scan(&id); err != nil {
		t.Fatal(err)
	}
	tx, err := e.pool.Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if err := e.svc.convergeCheck(r.ID, "locked.txt", "")(ctx, tx); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := e.svc.ResolveDivergence(ctx, id, ResolveDiscard, "admin", "192.0.2.1")
		done <- err
	}()
	select {
	case err := <-done:
		t.Fatalf("the resolution did not wait for the path's lock: %v", err)
	case <-time.After(300 * time.Millisecond):
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Errorf("resolve after the lock: %v", err)
	}
}

// TestConvergeCheckAfterPromotion: a change the puller read from the old home is not applied once the replica was
// promoted to be the home: the promotion updates the repository's row, which the check share-locks and reads.
func TestConvergeCheckAfterPromotion(t *testing.T) {
	e := newEnv(t)
	r := e.replicaRepo("mirror")
	e.put(r, "a.txt", "written at the new home")
	if _, err := e.pool.Exec(ctx, `UPDATE repositories SET replication_home = NULL WHERE id = $1`, r.ID); err != nil {
		t.Fatal(err)
	}
	_, err := e.arts.ApplyDelete(ctx, r.ID, "a.txt", 0, "test",
		artifact.ApplyOptions{ReleaseHold: true, Check: e.svc.convergeCheck(r.ID, "a.txt", "")})
	if !errors.Is(err, errNotReplica) {
		t.Fatalf("applying the old home's change after the promotion: %v", err)
	}
	if _, err := e.arts.Get(ctx, r.ID, "a.txt"); err != nil {
		t.Errorf("the new home's write: %v", err)
	}
}

// TestConcurrentResolutions: resolutions of two entries of one path, each of which updates the other's row, are
// ordered by the path's lock: one wins and the other finds its entry resolved (409), and neither deadlocks.
func TestConcurrentResolutions(t *testing.T) {
	e := newEnv(t)
	r := e.replicaRepo("mirror")
	for i := range 20 {
		path := "p" + strings.Repeat("x", i) + ".txt"
		var a, b int64
		if err := e.pool.QueryRow(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, home_digest)
			VALUES ($1, $2, 'held', 'sha256:aa') RETURNING id`, r.ID, path).Scan(&a); err != nil {
			t.Fatal(err)
		}
		if err := e.pool.QueryRow(ctx, `INSERT INTO replication_divergence (repository_id, path, reason, home_digest)
			VALUES ($1, $2, 'in_release', 'sha256:bb') RETURNING id`, r.ID, path).Scan(&b); err != nil {
			t.Fatal(err)
		}
		errs := make(chan error, 2)
		for _, id := range []int64{a, b} {
			go func() {
				_, err := e.svc.ResolveDivergence(ctx, id, ResolveReplica, "admin", "192.0.2.1")
				errs <- err
			}()
		}
		for range 2 {
			if err := <-errs; err != nil && !errors.Is(err, httpx.ErrConflict) {
				t.Fatalf("concurrent resolutions of %s: %v", path, err)
			}
		}
	}
}
