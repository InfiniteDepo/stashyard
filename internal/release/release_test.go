// SPDX-License-Identifier: Apache-2.0

package release_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"sync"
	"testing"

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
