// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// TestApplyLocalHold covers holds at a replica: the home's changes release only holds the home placed, a hold placed
// at the replica refuses them under the row lock (also when placed while they are applied), and only such a hold can
// be released at the replica.
func TestApplyLocalHold(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local')
		RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	ingest := func(content string) *blob.Upload {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	now := time.Now().UTC().Truncate(time.Millisecond)
	apply := func(path, content string, homeHold bool) error {
		_, _, err := s.Apply(ctx, repoID, path, "", ingest(content), artifact.Replicated{ContentType: "text/plain",
			CreatedAt: now, UpdatedAt: now, LegalHold: homeHold}, artifact.ApplyOptions{ReleaseHold: true})
		return err
	}
	hold := func(path string) (held, local bool) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT legal_hold, local_hold FROM artifacts WHERE repository_id = $1 AND path = $2`,
			repoID, path).Scan(&held, &local); err != nil {
			t.Fatal(err)
		}
		return held, local
	}

	// The home's own hold: its changes release it, and the replica cannot.
	if err := apply("home.txt", "one", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetLocalHold(ctx, repoID, "home.txt", false); !errors.Is(err, artifact.ErrHomeHold) ||
		!errors.Is(err, artifact.ErrHeld) {
		t.Errorf("releasing the home's hold at the replica: %v", err)
	}
	if held, local := hold("home.txt"); !held || local {
		t.Errorf("home hold after a refused release: held %v, local %v", held, local)
	}
	if err := apply("home.txt", "two", false); err != nil {
		t.Errorf("the home's change past its own hold: %v", err)
	}
	if held, _ := hold("home.txt"); held {
		t.Error("the home released its hold, the replica still holds")
	}

	// A hold placed at the replica wins over the home's changes and deletions.
	if err := apply("local.txt", "one", false); err != nil {
		t.Fatal(err)
	}
	if a, err := s.SetLocalHold(ctx, repoID, "local.txt", true); err != nil || !a.LegalHold {
		t.Fatalf("SetLocalHold = %+v, %v", a, err)
	}
	if err := apply("local.txt", "two", false); !errors.Is(err, artifact.ErrLocalHold) || !errors.Is(err, artifact.ErrHeld) {
		t.Errorf("the home's change past a local hold: %v", err)
	}
	if _, err := s.ApplyDelete(ctx, repoID, "local.txt", time.Hour, "replication:home",
		artifact.ApplyOptions{ReleaseHold: true}); !errors.Is(err, artifact.ErrLocalHold) {
		t.Errorf("the home's deletion past a local hold: %v", err)
	}
	if held, local := hold("local.txt"); !held || !local {
		t.Errorf("local hold after refused changes: held %v, local %v", held, local)
	}
	if a, err := s.SetLocalHold(ctx, repoID, "local.txt", false); err != nil || a.LegalHold {
		t.Fatalf("releasing the local hold = %+v, %v", a, err)
	}
	if err := apply("local.txt", "two", false); err != nil {
		t.Errorf("the home's change after the local hold's release: %v", err)
	}
	// Releasing what is not held does nothing; holding what the home holds makes the hold the replica's too.
	if _, err := s.SetLocalHold(ctx, repoID, "local.txt", false); err != nil {
		t.Errorf("releasing an artifact not held: %v", err)
	}
	if err := apply("both.txt", "one", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetLocalHold(ctx, repoID, "both.txt", true); err != nil {
		t.Fatal(err)
	}
	if err := apply("both.txt", "two", false); !errors.Is(err, artifact.ErrLocalHold) {
		t.Errorf("the home's change to an artifact both hold: %v", err)
	}
	if _, err := s.SetLocalHold(ctx, repoID, "both.txt", false); err != nil {
		t.Errorf("releasing the replica's hold on an artifact the home holds too: %v", err)
	}

	// Race: a hold placed at the replica while the home's changes are applied is never lost, whichever commits first.
	for i := range 40 {
		path := fmt.Sprintf("race/%d.txt", i)
		if err := apply(path, "zero", false); err != nil {
			t.Fatal(err)
		}
		var wg sync.WaitGroup
		var holdErr, applyErr, deleteErr error
		start := make(chan struct{})
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			_, holdErr = s.SetLocalHold(ctx, repoID, path, true)
		}()
		go func() {
			defer wg.Done()
			<-start
			applyErr = apply(path, fmt.Sprint("change ", i), false)
		}()
		go func() {
			defer wg.Done()
			<-start
			if i%2 == 0 {
				_, deleteErr = s.ApplyDelete(ctx, repoID, path, time.Hour, "replication:home",
					artifact.ApplyOptions{ReleaseHold: true})
			}
		}()
		close(start)
		wg.Wait()
		if applyErr != nil && !errors.Is(applyErr, artifact.ErrLocalHold) {
			t.Fatalf("%s: apply: %v", path, applyErr)
		}
		if deleteErr != nil && !errors.Is(deleteErr, artifact.ErrLocalHold) {
			t.Fatalf("%s: delete: %v", path, deleteErr)
		}
		if errors.Is(holdErr, artifact.ErrNotFound) {
			continue // the deletion ran first: there was nothing left to hold
		}
		if holdErr != nil {
			t.Fatalf("%s: hold: %v", path, holdErr)
		}
		var n int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM artifacts WHERE repository_id = $1 AND path = $2`,
			repoID, path).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n == 0 {
			t.Fatalf("%s: the home's deletion removed an artifact the replica holds", path)
		}
		if held, local := hold(path); !held || !local {
			t.Fatalf("%s: a hold placed at the replica was lost to the home's change: held %v, local %v", path, held, local)
		}
	}
}
