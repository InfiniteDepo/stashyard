// SPDX-License-Identifier: Apache-2.0

package release_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/release"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

func TestValidName(t *testing.T) {
	for name, want := range map[string]bool{"1.0": true, "v2.3.0-rc.1": true, "2026_12+build": true,
		"": false, ".hidden": false, "-x": false, "a/b": false, "../x": false, strings.Repeat("a", 129): false} {
		if release.ValidName(name) != want {
			t.Errorf("ValidName(%q) = %v", name, !want)
		}
	}
}

// TestReleasesProtectArtifacts: references are counted, so an artifact in two releases stays protected until both
// are deleted, and a delete racing a new release never removes an artifact the release references.
func TestReleasesProtectArtifacts(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	arts := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	s := release.NewStore(pool)
	var virt, lib int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('v', 'generic', 'virtual') RETURNING id`).Scan(&virt); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('lib', 'generic', 'local') RETURNING id`).Scan(&lib); err != nil {
		t.Fatal(err)
	}
	put := func(path, content string) {
		t.Helper()
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := arts.Put(ctx, lib, path, u, artifact.PutOptions{Overwrite: true}); err != nil {
			t.Fatal(err)
		}
	}
	pin := func(path string) release.Pin { return release.Pin{RepositoryID: lib, Repository: "lib", Path: path} }
	put("a", "a")
	put("b", "b")

	r1, err := s.Create(ctx, virt, "v", "1", "", "tester", []release.Pin{pin("a"), pin("a"), pin("b")})
	if err != nil || r1.Count != 2 {
		t.Fatalf("create = %+v, %v", r1, err)
	}
	if _, err := s.Create(ctx, virt, "v", "2", "", "tester", []release.Pin{pin("a")}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, virt, "v", "1", "", "tester", []release.Pin{pin("a")}); !errors.Is(err, httpx.ErrConflict) {
		t.Errorf("duplicate name: %v", err)
	}
	// A failed create (missing artifact) rolls back every reference it took.
	if _, err := s.Create(ctx, virt, "v", "3", "", "tester", []release.Pin{pin("b"), pin("missing")}); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("missing artifact: %v", err)
	}
	refs := func(path string) int {
		var n int
		if err := pool.QueryRow(ctx, "SELECT release_refs FROM artifacts WHERE repository_id = $1 AND path = $2", lib, path).Scan(&n); err != nil {
			t.Fatal(err)
		}
		return n
	}
	if refs("a") != 2 || refs("b") != 1 {
		t.Fatalf("refs a=%d b=%d", refs("a"), refs("b"))
	}

	if err := arts.Delete(ctx, lib, "a"); !errors.Is(err, artifact.ErrInRelease) {
		t.Errorf("delete in release: %v", err)
	}
	if err := s.Delete(ctx, virt, "v", "1"); err != nil {
		t.Fatal(err)
	}
	if err := arts.Delete(ctx, lib, "a"); !errors.Is(err, artifact.ErrInRelease) {
		t.Errorf("delete still in release 2: %v", err)
	}
	if err := arts.Delete(ctx, lib, "b"); err != nil {
		t.Errorf("delete after its release: %v", err)
	}
	if err := s.Delete(ctx, virt, "v", "2"); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, virt, "v", "2"); !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if err := arts.Delete(ctx, lib, "a"); err != nil {
		t.Errorf("delete after both releases: %v", err)
	}

	// Races: each round, a delete and a release of the same artifact run at once. Either the delete wins (and the
	// release fails), or the release wins and the artifact survives; never a release without its artifact.
	for i := range 20 {
		put("race", "race")
		name := "race-" + string(rune('a'+i))
		var wg sync.WaitGroup
		var createErr, deleteErr error
		wg.Go(func() { _, createErr = s.Create(ctx, virt, "v", name, "", "tester", []release.Pin{pin("race")}) })
		wg.Go(func() { deleteErr = arts.Delete(ctx, lib, "race") })
		wg.Wait()
		switch {
		case createErr == nil && deleteErr == nil:
			t.Fatalf("round %d: both the release and the delete succeeded", i)
		case createErr == nil:
			if !errors.Is(deleteErr, artifact.ErrInRelease) {
				t.Fatalf("round %d: delete = %v", i, deleteErr)
			}
			if err := s.Delete(ctx, virt, "v", name); err != nil {
				t.Fatal(err)
			}
			if err := arts.Delete(ctx, lib, "race"); err != nil {
				t.Fatal(err)
			}
		case !errors.Is(createErr, artifact.ErrNotFound) || deleteErr != nil:
			t.Fatalf("round %d: create = %v, delete = %v", i, createErr, deleteErr)
		}
	}
}

// fixture is a virtual repository and a member holding the given paths, each with its own content.
func fixture(t *testing.T, paths ...string) (context.Context, *pgxpool.Pool, *release.Store, *blob.Store, *artifact.Store, int64, func(string) release.Pin) {
	t.Helper()
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	arts := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var virt, lib int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('v', 'generic', 'virtual') RETURNING id`).Scan(&virt); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('lib', 'generic', 'local') RETURNING id`).Scan(&lib); err != nil {
		t.Fatal(err)
	}
	for _, p := range paths {
		u, err := blobs.Ingest(ctx, strings.NewReader("content of "+p), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := arts.Put(ctx, lib, p, u, artifact.PutOptions{}); err != nil {
			t.Fatal(err)
		}
	}
	return ctx, pool, release.NewStore(pool), blobs, arts, virt,
		func(p string) release.Pin { return release.Pin{RepositoryID: lib, Repository: "lib", Path: p} }
}

// TestConcurrentReleasesDoNotDeadlock creates and deletes releases of the same artifacts, listed in opposite orders,
// at once: rows are locked in one order, so every call succeeds instead of failing with a deadlock.
func TestConcurrentReleasesDoNotDeadlock(t *testing.T) {
	paths := []string{"a", "b", "c", "d", "e", "f"}
	ctx, _, s, _, _, virt, pin := fixture(t, paths...)
	forward, backward := make([]release.Pin, len(paths)), make([]release.Pin, len(paths))
	for i, p := range paths {
		forward[i], backward[len(paths)-1-i] = pin(p), pin(p)
	}
	for round := range 10 {
		var wg sync.WaitGroup
		errs := make([]error, 8)
		for i := range errs {
			pins := forward
			if i%2 == 1 {
				pins = backward
			}
			name := "r" + string(rune('a'+round)) + string(rune('a'+i))
			wg.Go(func() {
				if _, err := s.Create(ctx, virt, "v", name, "", "tester", pins); err != nil {
					errs[i] = err
					return
				}
				errs[i] = s.Delete(ctx, virt, "v", name)
			})
		}
		wg.Wait()
		for i, err := range errs {
			if err != nil {
				t.Fatalf("round %d, call %d: %v", round, i, err)
			}
		}
	}
}

// TestReleasedBlobSurvivesGC: a release pins content, so its blob is kept even if nothing else refers to it.
func TestReleasedBlobSurvivesGC(t *testing.T) {
	ctx, pool, s, blobs, arts, virt, pin := fixture(t, "a")
	a, err := arts.Get(ctx, pin("a").RepositoryID, "a")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Create(ctx, virt, "v", "1", "", "tester", []release.Pin{pin("a")}); err != nil {
		t.Fatal(err)
	}
	// Only the release refers to the blob now (the protected artifact row is gone some other way, for example a
	// manual repair).
	if _, err := pool.Exec(ctx, "DELETE FROM artifacts WHERE id = $1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "UPDATE blobs SET touched_at = now() - interval '1 year'"); err != nil {
		t.Fatal(err)
	}
	gc := func() {
		t.Helper()
		if _, err := blobs.GC(ctx, blob.GCOptions{Grace: time.Hour}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	gc()
	if ok, err := blobs.Exists(ctx, a.Digest); err != nil || !ok {
		t.Fatalf("the released blob was collected: %v, %v", ok, err)
	}
	if err := s.Delete(ctx, virt, "v", "1"); err != nil {
		t.Fatal(err)
	}
	gc()
	if ok, err := blobs.Exists(ctx, a.Digest); err != nil || ok {
		t.Errorf("the blob outlived its release: %v, %v", ok, err)
	}
}
