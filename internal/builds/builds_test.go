// SPDX-License-Identifier: Apache-2.0

package builds_test

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

type env struct {
	t     *testing.T
	ctx   context.Context
	pool  *pgxpool.Pool
	blobs *blob.Store
	arts  *artifact.Store
	repos *repo.Store
	s     *builds.Store
}

func setup(t *testing.T) *env {
	t.Helper()
	pool := dbtest.New(t)
	d, err := fs.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	blobs := blob.NewStore(pool, d)
	arts := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	return &env{t: t, ctx: context.Background(), pool: pool, blobs: blobs, arts: arts,
		repos: repo.NewStore(pool, nil, nil, nil), s: builds.NewStore(pool, arts)}
}

// everything is a cleanup policy that deletes every artifact it does not have to keep.
var everything = &repo.CleanupPolicy{Default: &repo.CleanupRule{Name: "all", Action: repo.CleanupDelete, MaxSize: 1,
	AllowDeleteLatest: true}}

func (e *env) repo(name string) *repo.Repository {
	e.t.Helper()
	rp, err := e.repos.Create(e.ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Local, Cleanup: everything})
	if err != nil {
		e.t.Fatal(err)
	}
	return rp
}

func (e *env) put(rp *repo.Repository, path, content string) *artifact.Artifact {
	e.t.Helper()
	u, err := e.blobs.Ingest(e.ctx, strings.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		e.t.Fatal(err)
	}
	a, err := e.arts.Put(e.ctx, rp.ID, path, u, artifact.PutOptions{Overwrite: true, ContentType: "text/plain"})
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) get(rp *repo.Repository, path string) *artifact.Artifact {
	e.t.Helper()
	a, err := e.arts.Get(e.ctx, rp.ID, path)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil
	}
	if err != nil {
		e.t.Fatal(err)
	}
	return a
}

func (e *env) refs(rp *repo.Repository, path string) int {
	e.t.Helper()
	var n int
	if err := e.pool.QueryRow(e.ctx, "SELECT release_refs FROM artifacts WHERE repository_id = $1 AND path = $2",
		rp.ID, path).Scan(&n); err != nil {
		e.t.Fatal(err)
	}
	return n
}

func pin(rp *repo.Repository, path string) builds.Pin {
	return builds.Pin{RepositoryID: rp.ID, Repository: rp.Name, Path: path}
}

// expect is build app #n's artifacts as a caller authorizing a promotion sees them.
func (e *env) expect(n string) []builds.Pin { return e.expectOf("app", n) }

// expectOf is build name #n's artifacts as a caller authorizing a change sees them.
func (e *env) expectOf(name, n string) []builds.Pin {
	e.t.Helper()
	b, err := e.s.Get(e.ctx, name, n)
	if err != nil {
		return nil
	}
	var out []builds.Pin
	for _, it := range b.Artifacts {
		rp, err := e.repos.Get(e.ctx, it.Repository)
		if err != nil {
			e.t.Fatal(err)
		}
		out = append(out, builds.Pin{RepositoryID: rp.ID, Repository: rp.Name, Path: it.Path, Digest: it.Digest})
	}
	return out
}

func target(rp *repo.Repository) builds.Target { return builds.Target{ID: rp.ID, Name: rp.Name} }

func TestValid(t *testing.T) {
	for s, want := range map[string]bool{"app": true, "42": true, "2026.12.13-1": true, "": false, "a/b": false, "-x": false} {
		if builds.ValidName(s) != want {
			t.Errorf("ValidName(%q) = %v", s, !want)
		}
	}
	good := "sha256:" + strings.Repeat("ab", 32)
	for d, want := range map[string]bool{good: true, strings.ToUpper(good): false, "sha256:abc": false, strings.Repeat("ab", 32): false} {
		if builds.ValidDigest(d) != want {
			t.Errorf("ValidDigest(%q) = %v", d, !want)
		}
	}
	for _, b := range []builds.Build{
		{Name: "app", Number: "1", CIURL: "javascript:alert(1)"},
		{Name: "app", Number: "1", CIURL: "https://"},
		{Name: "app", Number: "1/2"},
		{Name: "app", Number: "1", Properties: map[string]string{"": "x"}},
		{Name: "app", Number: "1", Properties: map[string]string{"msg": "a\x00b"}},
		{Name: "app", Number: "1", Properties: map[string]string{"msg": "a\x1b[31mb"}},
	} {
		if err := b.Validate(); !errors.Is(err, httpx.ErrBadRequest) {
			t.Errorf("Validate(%+v) = %v", b, err)
		}
	}
	// A commit message keeps its newlines and tabs.
	ok := builds.Build{Name: "app", Number: "1", Properties: map[string]string{"commit.message": "fix: x\r\n\n\tdetails"}}
	if err := ok.Validate(); err != nil {
		t.Errorf("Validate(%+v) = %v", ok, err)
	}
}

// TestRecordAndClose: a build pins what it produced (checking the digests the CI job saw), protects it until the
// build is deleted, takes more artifacts while open, and refuses changes once closed.
func TestRecordAndClose(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	a := e.put(lib, "app/1/app.jar", "jar")
	e.put(lib, "app/1/app.pom", "pom")
	e.put(lib, "app/1/notes.txt", "notes")
	started := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	meta := &builds.Build{Name: "app", Number: "1", VCSRevision: "0123abc", VCSURL: "https://git.example.org/example-org/example-repo",
		CIURL: "https://ci.example.org/runs/1", StartedAt: &started, Properties: map[string]string{"env.JAVA": "21"}}
	jar := pin(lib, "app/1/app.jar")
	jar.Digest = a.Digest
	dep := builds.Dependency{Repository: "maven-central", Path: "org/example/dep/1.0/dep-1.0.jar", Digest: "sha256:" + strings.Repeat("0", 64)}

	// A digest that does not match, or a missing artifact, records nothing.
	bad := pin(lib, "app/1/app.pom")
	bad.Digest = a.Digest
	if _, err := e.s.Create(e.ctx, meta, "ci", []builds.Pin{jar, bad}, nil, false, nil); !errors.Is(err, builds.ErrChecksum) {
		t.Fatalf("mismatched digest: %v", err)
	}
	if _, err := e.s.Create(e.ctx, meta, "ci", []builds.Pin{jar, pin(lib, "nope")}, nil, false, nil); !errors.Is(err, artifact.ErrNotFound) {
		t.Fatalf("missing artifact: %v", err)
	}
	if e.refs(lib, "app/1/app.jar") != 0 {
		t.Fatal("a failed record left a reference")
	}

	b, err := e.s.Create(e.ctx, meta, "ci", []builds.Pin{jar, jar, pin(lib, "app/1/app.pom")}, []builds.Dependency{dep}, false, nil)
	if err != nil {
		t.Fatal(err)
	}
	if b.Count != 2 || b.Closed || b.CreatedBy != "ci" || b.Artifacts[0].Digest != a.Digest || len(b.Dependencies) != 1 ||
		b.Properties["env.JAVA"] != "21" || !b.StartedAt.Equal(started) || len(b.Repositories) != 1 {
		t.Fatalf("build = %+v", b)
	}
	if _, err := e.s.Create(e.ctx, meta, "ci", []builds.Pin{jar}, nil, false, nil); !errors.Is(err, httpx.ErrConflict) {
		t.Errorf("record twice: %v", err)
	}
	// Open: more artifacts can be added (one again, which changes nothing).
	if b, err = e.s.Add(e.ctx, "app", "1", []builds.Pin{jar, pin(lib, "app/1/notes.txt")}, []builds.Dependency{dep}); err != nil || b.Count != 3 {
		t.Fatalf("add = %+v, %v", b, err)
	}
	if e.refs(lib, "app/1/app.jar") != 1 || e.refs(lib, "app/1/notes.txt") != 1 {
		t.Fatalf("refs = %d, %d", e.refs(lib, "app/1/app.jar"), e.refs(lib, "app/1/notes.txt"))
	}

	// Protected: no delete, no overwrite with other content.
	if err := e.arts.Delete(e.ctx, lib.ID, "app/1/app.jar"); !errors.Is(err, artifact.ErrInRelease) {
		t.Errorf("delete of a build artifact: %v", err)
	}
	u, _ := e.blobs.Ingest(e.ctx, strings.NewReader("other"), blob.Expect{Size: -1})
	if _, err := e.arts.Put(e.ctx, lib.ID, "app/1/app.jar", u, artifact.PutOptions{Overwrite: true}); !errors.Is(err, artifact.ErrInRelease) {
		t.Errorf("overwrite of a build artifact: %v", err)
	}
	if err := e.repos.Delete(e.ctx, "lib"); !errors.Is(err, repo.ErrInRelease) {
		t.Errorf("delete of the repository: %v", err)
	}

	// Closed: immutable. Closing again changes nothing.
	if b, err = e.s.Close(e.ctx, "app", "1", nil); err != nil || !b.Closed || b.FinishedAt == nil {
		t.Fatalf("close = %+v, %v", b, err)
	}
	closedAt := *b.ClosedAt
	if b, err = e.s.Close(e.ctx, "app", "1", nil); err != nil || !b.ClosedAt.Equal(closedAt) {
		t.Errorf("close again = %+v, %v", b, err)
	}
	if _, err := e.s.Add(e.ctx, "app", "1", []builds.Pin{pin(lib, "app/1/notes.txt")}, nil); !errors.Is(err, builds.ErrClosed) {
		t.Errorf("add to a closed build: %v", err)
	}
	if _, err := e.s.Close(e.ctx, "app", "2", nil); !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("close a missing build: %v", err)
	}

	list, err := e.s.List(e.ctx, "", 0, 10)
	if err != nil || len(list) != 1 || list[0].Count != 3 || list[0].Artifacts != nil {
		t.Errorf("list = %+v, %v", list, err)
	}

	// Deleting the build lifts the protection.
	if err := e.s.Delete(e.ctx, "app", "1", e.expectOf("app", "1")); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Delete(e.ctx, "app", "1", e.expectOf("app", "1")); !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
	if err := e.arts.Delete(e.ctx, lib.ID, "app/1/app.jar"); err != nil {
		t.Errorf("delete after the build: %v", err)
	}
}

// closedBuild records and closes build app #n with paths of rp.
func (e *env) closedBuild(n string, rp *repo.Repository, paths ...string) {
	e.t.Helper()
	var pins []builds.Pin
	for _, p := range paths {
		pins = append(pins, pin(rp, p))
	}
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: n}, "ci", pins, nil, true, nil); err != nil {
		e.t.Fatal(err)
	}
}

// TestPromote: copy and move, re-promotion changing nothing, and refusals that leave everything as it was.
func TestPromote(t *testing.T) {
	e := setup(t)
	lib, qa, prod := e.repo("lib"), e.repo("qa"), e.repo("prod")
	jar := e.put(lib, "app/1/app.jar", "jar")
	e.put(lib, "app/1/app.pom", "pom")
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci",
		[]builds.Pin{pin(lib, "app/1/app.jar"), pin(lib, "app/1/app.pom")}, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "", "rm"); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("promote an open build: %v", err)
	}
	if _, err := e.s.Close(e.ctx, "app", "1", nil); err != nil {
		t.Fatal(err)
	}
	for _, bad := range [][2]string{{"../x", builds.Copy}, {"staged", "teleport"}} {
		if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), bad[0], bad[1], "", "rm"); !errors.Is(err, httpx.ErrBadRequest) {
			t.Errorf("promote %v: %v", bad, err)
		}
	}

	// Copy: the copies keep the content and its metadata; the build still pins the originals.
	res, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "for QA", "rm")
	if err != nil || !res.Created || res.Copied != 2 || res.Unchanged != 0 || res.Promotion.PromotedBy != "rm" {
		t.Fatalf("copy = %+v, %v", res, err)
	}
	if c := e.get(qa, "app/1/app.jar"); c == nil || c.Digest != jar.Digest || c.ContentType != "text/plain" || c.UploadedBy != "rm" {
		t.Fatalf("copy = %+v", c)
	}
	if e.refs(lib, "app/1/app.jar") != 1 || e.refs(qa, "app/1/app.jar") != 0 {
		t.Errorf("after copy refs lib=%d qa=%d", e.refs(lib, "app/1/app.jar"), e.refs(qa, "app/1/app.jar"))
	}
	// Idempotent: the same promotion again copies and records nothing; a copy deleted since is copied again.
	res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "again", "someone")
	if err != nil || res.Created || res.Copied != 0 || res.Unchanged != 2 || res.Promotion.Comment != "for QA" {
		t.Fatalf("copy again = %+v, %v", res, err)
	}
	if err := e.arts.Delete(e.ctx, qa.ID, "app/1/app.pom"); err != nil {
		t.Fatal(err)
	}
	if res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "", "rm"); err != nil || res.Copied != 1 || res.Unchanged != 1 {
		t.Fatalf("copy after a delete = %+v, %v", res, err)
	}

	// A target path holding other content refuses the whole promotion: nothing is copied or moved.
	e.put(prod, "app/1/app.pom", "a different pom")
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", builds.Move, "", "rm"); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("move onto other content: %v", err)
	}
	if e.get(prod, "app/1/app.jar") != nil || e.get(lib, "app/1/app.jar") == nil {
		t.Fatal("a refused promotion changed something")
	}
	if err := e.arts.Delete(e.ctx, prod.ID, "app/1/app.pom"); err != nil {
		t.Fatal(err)
	}
	// An artifact another build also pins cannot be moved away from it.
	e.closedBuild("other", lib, "app/1/app.pom")
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", builds.Move, "", "rm"); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("move of a shared artifact: %v", err)
	}
	if err := e.s.Delete(e.ctx, "app", "other", e.expectOf("app", "other")); err != nil {
		t.Fatal(err)
	}

	// Move: the sources go, the build pins the copies, which are now protected.
	res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", builds.Move, "", "rm")
	if err != nil || !res.Created || res.Moved != 2 {
		t.Fatalf("move = %+v, %v", res, err)
	}
	if e.get(lib, "app/1/app.jar") != nil || e.get(prod, "app/1/app.jar") == nil {
		t.Fatal("move did not move")
	}
	if e.refs(prod, "app/1/app.jar") != 1 {
		t.Errorf("moved artifact refs = %d", e.refs(prod, "app/1/app.jar"))
	}
	if err := e.arts.Delete(e.ctx, prod.ID, "app/1/app.jar"); !errors.Is(err, artifact.ErrInRelease) {
		t.Errorf("delete of a moved build artifact: %v", err)
	}
	b, err := e.s.Get(e.ctx, "app", "1")
	// The status is per target: the build is still staged in qa.
	if err != nil || b.Statuses["prod"] != "released" || b.Statuses["qa"] != "staged" || len(b.Statuses) != 2 ||
		len(b.Promotions) != 2 || b.Artifacts[0].Repository != "prod" ||
		len(b.Repositories) != 1 || b.Repositories[0] != "prod" {
		t.Fatalf("build after move = %+v, %v", b, err)
	}
	if res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", builds.Move, "", "rm"); err != nil || res.Created || res.Unchanged != 2 {
		t.Errorf("move again = %+v, %v", res, err)
	}
	// Moving back where a copy already is: the copy is kept and pinned.
	if res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "rollback", builds.Move, "", "rm"); err != nil || res.Moved != 2 {
		t.Fatalf("move to qa = %+v, %v", res, err)
	}
	if e.refs(qa, "app/1/app.jar") != 1 || e.get(prod, "app/1/app.jar") != nil {
		t.Errorf("after moving to qa: refs %d", e.refs(qa, "app/1/app.jar"))
	}
}

// TestPromoteRefusesChecksumMismatch: if an artifact no longer holds what the build recorded (whatever changed
// it), promotion refuses and changes nothing.
func TestPromoteRefusesChecksumMismatch(t *testing.T) {
	e := setup(t)
	lib, prod := e.repo("lib"), e.repo("prod")
	e.put(lib, "a", "a")
	e.put(lib, "b", "b")
	other := e.put(lib, "c", "c")
	e.closedBuild("1", lib, "a", "b")
	if _, err := e.pool.Exec(e.ctx, "UPDATE artifacts SET blob_digest = $1 WHERE repository_id = $2 AND path = 'b'",
		other.Digest, lib.ID); err != nil {
		t.Fatal(err)
	}
	for _, mode := range []string{builds.Copy, builds.Move} {
		_, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", mode, "", "rm")
		if !errors.Is(err, builds.ErrChecksum) || !strings.Contains(err.Error(), "lib/b") {
			t.Errorf("%s: %v", mode, err)
		}
	}
	if e.get(prod, "a") != nil || e.get(lib, "a") == nil {
		t.Error("a refused promotion changed something")
	}
	if b, _ := e.s.Get(e.ctx, "app", "1"); len(b.Promotions) != 0 {
		t.Errorf("a refused promotion was recorded: %+v", b.Promotions)
	}
}

// TestBuildProtectsFromCleanup: cleanup keeps what a build pinned, says why, and deletes it once the build is gone.
func TestBuildProtectsFromCleanup(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	e.put(lib, "a", "content of a")
	e.put(lib, "b", "content of b")
	e.closedBuild("1", lib, "a")
	svc := cleanup.New(e.pool, e.repos, cleanup.Options{Audit: audit.New(e.pool, nil)})
	pv, err := svc.Preview(e.ctx, lib, nil, 100)
	if err != nil {
		t.Fatal(err)
	}
	if pv.Protected[cleanup.ProtectBuild] != 1 || len(pv.Candidates) != 1 || pv.Candidates[0].Path != "b" {
		t.Fatalf("preview = %+v", pv)
	}
	if _, err := svc.Run(e.ctx, lib, cleanup.TriggerManual, "tester"); err != nil {
		t.Fatal(err)
	}
	if e.get(lib, "a") == nil || e.get(lib, "b") != nil {
		t.Fatal("cleanup did not keep exactly the build's artifact")
	}
	if err := e.s.Delete(e.ctx, "app", "1", e.expectOf("app", "1")); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Run(e.ctx, lib, cleanup.TriggerManual, "tester"); err != nil {
		t.Fatal(err)
	}
	if e.get(lib, "a") != nil {
		t.Error("cleanup kept an artifact after its build was deleted")
	}
}

// TestBuildBlobSurvivesGC: a build pins content, so its blob is kept even if nothing else refers to it.
func TestBuildBlobSurvivesGC(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	a := e.put(lib, "a", "a")
	e.closedBuild("1", lib, "a")
	// Only the build refers to the blob now (the artifact row is gone some other way, such as a manual repair).
	if _, err := e.pool.Exec(e.ctx, "DELETE FROM artifacts WHERE id = $1", a.ID); err != nil {
		t.Fatal(err)
	}
	gc := func() {
		t.Helper()
		if _, err := e.pool.Exec(e.ctx, "UPDATE blobs SET touched_at = now() - interval '1 year'"); err != nil {
			t.Fatal(err)
		}
		if _, err := e.blobs.GC(e.ctx, blob.GCOptions{Grace: time.Hour}, slog.New(slog.DiscardHandler)); err != nil {
			t.Fatal(err)
		}
	}
	gc()
	if ok, err := e.blobs.Exists(e.ctx, a.Digest); err != nil || !ok {
		t.Fatalf("the build's blob was collected: %v, %v", ok, err)
	}
	if err := e.s.Delete(e.ctx, "app", "1", e.expectOf("app", "1")); err != nil {
		t.Fatal(err)
	}
	gc()
	if ok, err := e.blobs.Exists(e.ctx, a.Digest); err != nil || ok {
		t.Errorf("the blob outlived its build: %v, %v", ok, err)
	}
}

// TestConcurrentPromoteAndCleanup moves a build back and forth between two repositories while cleanup runs on both
// with a policy deleting everything it may, uploads overwrite the build's paths, and other builds pin and unpin the
// same artifacts. No call deadlocks, and every artifact the build pins exists with the content it recorded.
func TestConcurrentPromoteAndCleanup(t *testing.T) {
	e := setup(t)
	lib, prod := e.repo("lib"), e.repo("prod")
	paths := []string{"p/a", "p/b", "p/c", "p/d", "p/e", "p/f"}
	want := map[string]string{}
	for _, p := range paths {
		want[p] = e.put(lib, p, "content of "+p).Digest
	}
	e.closedBuild("1", lib, paths...)
	svc := cleanup.New(e.pool, e.repos, cleanup.Options{Audit: audit.New(e.pool, nil)})
	repos := []*repo.Repository{lib, prod}
	moves := 0
	for round := range 12 {
		from, to := repos[round%2], repos[(round+1)%2]
		for _, p := range []string{"x/1", "x/2"} {
			e.put(from, p, "filler")
			e.put(to, p, "filler")
		}
		var wg sync.WaitGroup
		var errs [6]error
		wg.Go(func() {
			_, errs[0] = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(to), "s"+fmt.Sprint(round), builds.Move, "", "rm")
		})
		wg.Go(func() { _, errs[1] = svc.Run(e.ctx, from, cleanup.TriggerManual, "tester") })
		wg.Go(func() { _, errs[2] = svc.Run(e.ctx, to, cleanup.TriggerManual, "tester") })
		wg.Go(func() {
			// Uploads of other content to the build's paths: refused while pinned, stored where they are not.
			for _, p := range paths[:2] {
				u, err := e.blobs.Ingest(e.ctx, strings.NewReader("overwrite"), blob.Expect{Size: -1})
				if err != nil {
					errs[3] = err
					return
				}
				if _, err := e.arts.Put(e.ctx, to.ID, p, u, artifact.PutOptions{Overwrite: true}); err != nil &&
					!errors.Is(err, artifact.ErrInRelease) {
					errs[3] = err
					return
				}
			}
		})
		wg.Go(func() {
			// A copy to the same target, which may find either the source or the moved artifacts.
			_, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(to), "c"+fmt.Sprint(round), builds.Copy, "", "rm")
			if err != nil && !errors.Is(err, httpx.ErrConflict) {
				errs[4] = err
			}
		})
		wg.Go(func() {
			if _, err := e.s.Create(e.ctx, &builds.Build{Name: "other", Number: fmt.Sprint(round)}, "ci",
				[]builds.Pin{pin(from, "x/1"), pin(from, "x/2")}, nil, true, nil); err != nil && !errors.Is(err, artifact.ErrNotFound) {
				errs[5] = err
				return
			}
			if err := e.s.Delete(e.ctx, "other", fmt.Sprint(round), e.expectOf("other", fmt.Sprint(round))); err != nil && !errors.Is(err, httpx.ErrNotFound) {
				errs[5] = err
			}
		})
		wg.Wait()
		for i, err := range errs {
			// The move may meet a target path an upload just filled with other content: a refusal, not a failure.
			if err != nil && (i != 0 || !errors.Is(err, httpx.ErrConflict)) {
				t.Fatalf("round %d, call %d: %v", round, i, err)
			}
		}
		b, err := e.s.Get(e.ctx, "app", "1")
		if err != nil {
			t.Fatal(err)
		}
		if len(b.Artifacts) != len(paths) {
			t.Fatalf("round %d: build has %d artifacts", round, len(b.Artifacts))
		}
		for _, it := range b.Artifacts {
			rp := lib
			if it.Repository == "prod" {
				rp = prod
			}
			a := e.get(rp, it.Path)
			if a == nil || a.Digest != want[it.Path] || it.Digest != want[it.Path] || e.refs(rp, it.Path) < 1 {
				t.Fatalf("round %d: %s/%s = %+v, want %s pinned", round, it.Repository, it.Path, a, want[it.Path])
			}
		}
		if errs[0] == nil {
			moves++
		} else {
			// Clear the conflicting uploads so the next round can move.
			for _, p := range paths {
				if a := e.get(to, p); a != nil && a.Digest != want[p] {
					if err := e.arts.Delete(e.ctx, to.ID, p); err != nil {
						t.Fatal(err)
					}
				}
			}
		}
	}
	if moves < 3 {
		t.Errorf("only %d of 12 rounds moved the build", moves)
	}
}

// TestPromoteWaitsForCleanupBatch: a move waits for a cleanup batch that holds the target's row and then inserts
// the deleted copy into the trash, which references the blob the move has locked. The blob lock must not block that
// reference, or the two deadlock.
func TestPromoteWaitsForCleanupBatch(t *testing.T) {
	e := setup(t)
	lib, qa := e.repo("lib"), e.repo("qa")
	a := e.put(lib, "a", "content of a")
	e.closedBuild("1", lib, "a")
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "", "rm"); err != nil {
		t.Fatal(err)
	}
	tx, err := e.pool.Begin(e.ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(e.ctx) }()
	// What a cleanup batch does: lock the rows, then delete them into the trash.
	if _, err := tx.Exec(e.ctx, "SELECT 1 FROM artifacts WHERE repository_id = $1 AND path = 'a' FOR UPDATE", qa.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	var res *builds.PromoteResult
	go func() {
		var err error
		res, err = e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "released", builds.Move, "", "rm")
		done <- err
	}()
	for i := 0; ; i++ {
		var n int
		if err := e.pool.QueryRow(e.ctx, `SELECT count(*) FROM pg_stat_activity
			WHERE wait_event_type = 'Lock' AND datname = current_database()`).Scan(&n); err != nil {
			t.Fatal(err)
		}
		if n > 0 {
			break
		}
		if i == 500 {
			t.Fatal("the move never waited for the batch")
		}
		time.Sleep(10 * time.Millisecond)
	}
	if _, err := tx.Exec(e.ctx, `WITH d AS (DELETE FROM artifacts WHERE repository_id = $1 AND path = 'a' RETURNING *)
		INSERT INTO trash (repository_id, path, blob_digest, size, content_type, metadata, created_at, updated_at,
			expires_at, deleted_by)
		SELECT repository_id, path, blob_digest, size, content_type, metadata, created_at, updated_at, now(), 'cleanup'
		FROM d`, qa.ID); err != nil {
		t.Fatalf("the batch's trash insert: %v", err)
	}
	if err := tx.Commit(e.ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatalf("move: %v", err)
	}
	if c := e.get(qa, "a"); res.Moved != 1 || c == nil || c.Digest != a.Digest || e.refs(qa, "a") != 1 || e.get(lib, "a") != nil {
		t.Errorf("after the move: %+v, %+v", res, c)
	}
}

// TestPromoteSamePathTwice: a build with artifacts at the same path in two repositories promotes them to one target
// if they hold the same content, and refuses otherwise.
func TestPromoteSamePathTwice(t *testing.T) {
	e := setup(t)
	lib, qa, prod := e.repo("lib"), e.repo("qa"), e.repo("prod")
	e.put(lib, "same", "same")
	e.put(qa, "same", "same")
	e.put(lib, "differs", "one")
	e.put(qa, "differs", "two")
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci",
		[]builds.Pin{pin(lib, "same"), pin(qa, "same")}, nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if res, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(prod), "released", builds.Move, "", "rm"); err != nil || res.Moved != 2 {
		t.Fatalf("move = %+v, %v", res, err)
	}
	if b, _ := e.s.Get(e.ctx, "app", "1"); len(b.Artifacts) != 1 || e.refs(prod, "same") != 1 || e.get(lib, "same") != nil || e.get(qa, "same") != nil {
		t.Errorf("after the move: %+v", b)
	}
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "2"}, "ci",
		[]builds.Pin{pin(lib, "differs"), pin(qa, "differs")}, nil, true, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Promote(e.ctx, "app", "2", e.expect("2"), target(prod), "released", builds.Copy, "", "rm"); !errors.Is(err, httpx.ErrConflict) {
		t.Errorf("copy of two contents to one path: %v", err)
	}
}

// TestPromoteRespectsQuota: promotion stores artifacts in the target like an upload, so the target's hard quota
// refuses it, and the refusal leaves everything as it was.
func TestPromoteRespectsQuota(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	small, err := e.repos.Create(e.ctx, &repo.Repository{Name: "small", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{Quota: &quota.Limits{HardArtifacts: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	e.put(lib, "a", "content of a")
	e.put(lib, "b", "content of b")
	e.closedBuild("1", lib, "a", "b")
	for _, mode := range []string{builds.Copy, builds.Move} {
		if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(small), "released", mode, "", "rm"); !errors.Is(err, quota.ErrExceeded) {
			t.Errorf("%s past the hard quota: %v", mode, err)
		}
	}
	if e.get(small, "a") != nil || e.get(lib, "a") == nil || e.get(lib, "b") == nil {
		t.Error("a refused promotion changed something")
	}
	if b, _ := e.s.Get(e.ctx, "app", "1"); len(b.Promotions) != 0 || b.Artifacts[0].Repository != "lib" {
		t.Errorf("a refused promotion was recorded: %+v", b)
	}
}

// TestPromoteRefusesChangedArtifacts: the caller authorizes a promotion against the artifacts it read; if the build
// pins others by the time it runs, it is refused and nothing changes.
func TestPromoteRefusesChangedArtifacts(t *testing.T) {
	e := setup(t)
	lib, qa := e.repo("lib"), e.repo("qa")
	e.put(lib, "a.txt", "a")
	e.put(lib, "b.txt", "b")
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci", []builds.Pin{pin(lib, "a.txt")}, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	stale := e.expect("1")
	if _, err := e.s.Add(e.ctx, "app", "1", []builds.Pin{pin(lib, "b.txt")}, nil); err != nil {
		t.Fatal(err)
	}
	if _, err := e.s.Close(e.ctx, "app", "1", nil); err != nil {
		t.Fatal(err)
	}
	for name, expect := range map[string][]builds.Pin{"fewer": stale, "none": nil,
		"another digest": {e.expect("1")[0], {RepositoryID: lib.ID, Repository: "lib", Path: "b.txt", Digest: "sha256:" + strings.Repeat("0", 64)}}} {
		if _, err := e.s.Promote(e.ctx, "app", "1", expect, target(qa), "staged", builds.Copy, "", "rm"); !errors.Is(err, httpx.ErrConflict) {
			t.Errorf("promote with %s artifacts: %v", name, err)
		}
	}
	if e.get(qa, "a.txt") != nil || e.get(qa, "b.txt") != nil {
		t.Fatal("a refused promotion copied something")
	}
	if b, _ := e.s.Get(e.ctx, "app", "1"); len(b.Promotions) != 0 {
		t.Errorf("a refused promotion was recorded: %+v", b.Promotions)
	}
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "", "rm"); err != nil {
		t.Errorf("promote with the current artifacts: %v", err)
	}
}

// TestDependencyLimitBeforeWriting: a build over the dependency limit is refused before anything is written.
func TestDependencyLimitBeforeWriting(t *testing.T) {
	e := setup(t)
	deps := func(from, n int) []builds.Dependency {
		out := make([]builds.Dependency, n)
		for i := range out {
			out[i] = builds.Dependency{Repository: "central", Path: fmt.Sprintf("dep/%d.jar", from+i),
				Digest: "sha256:" + strings.Repeat("1", 64)}
		}
		return out
	}
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci", nil, deps(0, builds.MaxDependencies-1), false, nil); err != nil {
		t.Fatal(err)
	}
	// Ones already recorded do not count twice; one more new one is one too many.
	if _, err := e.s.Add(e.ctx, "app", "1", nil, deps(0, 10)); err != nil {
		t.Fatalf("add recorded dependencies again: %v", err)
	}
	if _, err := e.s.Add(e.ctx, "app", "1", nil, deps(builds.MaxDependencies-2, 3)); !errors.Is(err, httpx.ErrBadRequest) {
		t.Fatalf("add over the limit: %v", err)
	}
	var n int
	if err := e.pool.QueryRow(e.ctx, "SELECT count(*) FROM build_dependencies").Scan(&n); err != nil || n != builds.MaxDependencies-1 {
		t.Fatalf("dependencies after a refused add = %d, %v", n, err)
	}
	if _, err := e.s.Add(e.ctx, "app", "1", nil, deps(builds.MaxDependencies-2, 2)); err != nil {
		t.Fatalf("add up to the limit: %v", err)
	}
}

// TestGetIsASnapshot: a build read while it is moved between repositories is consistent: its repositories are
// those of its artifacts.
func TestGetIsASnapshot(t *testing.T) {
	e := setup(t)
	a, b := e.repo("a"), e.repo("b")
	var paths []string
	for i := range 20 {
		paths = append(paths, fmt.Sprintf("f%02d.txt", i))
		e.put(a, paths[i], paths[i])
	}
	e.closedBuild("1", a, paths...)
	done := make(chan struct{})
	var wg sync.WaitGroup
	wg.Go(func() {
		defer close(done)
		for i := range 40 {
			to := target(b)
			if i%2 == 1 {
				to = target(a)
			}
			if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), to, fmt.Sprintf("s%d", i), builds.Move, "", "rm"); err != nil {
				t.Errorf("move %d: %v", i, err)
				return
			}
		}
	})
	reads := 0
	for stop := false; !stop; reads++ {
		select {
		case <-done:
			stop = true
		default:
		}
		got, err := e.s.Get(e.ctx, "app", "1")
		if err != nil {
			t.Fatal(err)
		}
		in := map[string]bool{}
		for _, r := range got.Repositories {
			in[r] = true
		}
		for _, it := range got.Artifacts {
			if !in[it.Repository] {
				t.Fatalf("read %d: artifact in %s, repositories %v", reads, it.Repository, got.Repositories)
			}
		}
		if got.Count != len(got.Artifacts) || len(got.Repositories) != 1 {
			t.Fatalf("read %d: count %d, %d artifacts, repositories %v", reads, got.Count, len(got.Artifacts), got.Repositories)
		}
	}
	wg.Wait()
}

// committedHook records, each time it is told changes committed, whether the promoted copy is visible to others.
type committedHook struct {
	e       *env
	rp      *repo.Repository
	visible []bool
}

func (h *committedHook) InTx(context.Context, pgx.Tx, artifact.Change) error { return nil }

func (h *committedHook) Committed() {
	var n int
	if err := h.e.pool.QueryRow(h.e.ctx, "SELECT count(*) FROM artifacts WHERE repository_id = $1", h.rp.ID).Scan(&n); err != nil {
		h.e.t.Error(err)
	}
	h.visible = append(h.visible, n > 0)
}

// TestPromoteTellsHookAfterCommit: the artifact hook (replication, events) hears of promoted copies once they have
// committed, not when their savepoint is released.
func TestPromoteTellsHookAfterCommit(t *testing.T) {
	e := setup(t)
	lib, qa := e.repo("lib"), e.repo("qa")
	e.put(lib, "a.txt", "a")
	e.closedBuild("1", lib, "a.txt")
	h := &committedHook{e: e, rp: qa}
	e.arts.SetHook(h)
	if _, err := e.s.Promote(e.ctx, "app", "1", e.expect("1"), target(qa), "staged", builds.Copy, "", "rm"); err != nil {
		t.Fatal(err)
	}
	if len(h.visible) != 1 || !h.visible[0] {
		t.Errorf("hook told %d times, copy visible each time: %v", len(h.visible), h.visible)
	}
}

// TestReplaceOpenBuild: recording a build that exists replaces it only if it is open and holds exactly the
// artifacts the caller authorized the replacement against; the replaced build's pins are lifted.
func TestReplaceOpenBuild(t *testing.T) {
	e := setup(t)
	mine, dev := e.repo("mine"), e.repo("dev")
	e.put(mine, "m.bin", "squat")
	e.put(dev, "app.jar", "jar")
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "7"}, "mallory", []builds.Pin{pin(mine, "m.bin")}, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	ci := &builds.Build{Name: "app", Number: "7"}
	jar := []builds.Pin{pin(dev, "app.jar")}
	if _, err := e.s.Create(e.ctx, ci, "ci", jar, nil, true, nil); !errors.Is(err, builds.ErrExists) {
		t.Fatalf("record over an existing build: %v", err)
	}
	stale := []builds.Pin{{RepositoryID: mine.ID, Repository: "mine", Path: "other.bin"}}
	if _, err := e.s.Create(e.ctx, ci, "ci", jar, nil, true, &builds.Replace{Expect: stale}); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("replace with other artifacts expected: %v", err)
	}
	b, err := e.s.Create(e.ctx, ci, "ci", jar, nil, true, &builds.Replace{Expect: e.expect("7")})
	if err != nil || b.CreatedBy != "ci" || !b.Closed || b.Repositories[0] != "dev" {
		t.Fatalf("replace = %+v, %v", b, err)
	}
	if e.refs(mine, "m.bin") != 0 || e.refs(dev, "app.jar") != 1 {
		t.Errorf("refs after replace: mine %d, dev %d", e.refs(mine, "m.bin"), e.refs(dev, "app.jar"))
	}
	// A closed build is never replaced.
	if _, err := e.s.Create(e.ctx, ci, "mallory", []builds.Pin{pin(mine, "m.bin")}, nil, false, &builds.Replace{Expect: e.expect("7")}); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("replace a closed build: %v", err)
	}
	if b, _ := e.s.Get(e.ctx, "app", "7"); b.CreatedBy != "ci" {
		t.Errorf("after a refused replace: %+v", b)
	}
}

// TestDeleteRefusesChangedBuild: a deletion is authorized against the build's artifacts; if it holds others when it
// runs, nothing is deleted.
func TestDeleteRefusesChangedBuild(t *testing.T) {
	e := setup(t)
	lib := e.repo("lib")
	e.put(lib, "a", "a")
	e.put(lib, "b", "b")
	if _, err := e.s.Create(e.ctx, &builds.Build{Name: "app", Number: "1"}, "ci", []builds.Pin{pin(lib, "a")}, nil, false, nil); err != nil {
		t.Fatal(err)
	}
	stale := e.expect("1")
	if _, err := e.s.Add(e.ctx, "app", "1", []builds.Pin{pin(lib, "b")}, nil); err != nil {
		t.Fatal(err)
	}
	if err := e.s.Delete(e.ctx, "app", "1", stale); !errors.Is(err, httpx.ErrConflict) {
		t.Fatalf("delete with stale artifacts: %v", err)
	}
	if e.refs(lib, "b") != 1 {
		t.Fatal("a refused delete lifted a pin")
	}
	if err := e.s.Delete(e.ctx, "app", "1", e.expect("1")); err != nil {
		t.Fatal(err)
	}
}

// TestPromoteLogsSoftQuotaAfterCommit: a promotion that crosses the target's soft quota and is then refused (over
// the hard limit) logs nothing; one that commits logs the crossing.
func TestPromoteLogsSoftQuotaAfterCommit(t *testing.T) {
	e := setup(t)
	var logs strings.Builder
	var mu sync.Mutex
	arts := artifact.NewStore(e.pool, e.blobs, slog.New(slog.NewTextHandler(lockedWriter{&mu, &logs}, nil)))
	s := builds.NewStore(e.pool, arts)
	lib := e.repo("lib")
	tight, err := e.repos.Create(e.ctx, &repo.Repository{Name: "tight", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{Quota: &quota.Limits{SoftArtifacts: 1, HardArtifacts: 2}}})
	if err != nil {
		t.Fatal(err)
	}
	soft, err := e.repos.Create(e.ctx, &repo.Repository{Name: "soft", Format: "generic", Kind: repo.Local,
		Local: &repo.LocalConfig{Quota: &quota.Limits{SoftArtifacts: 1}}})
	if err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a", "b", "c"} {
		e.put(lib, p, "content of "+p)
	}
	e.closedBuild("1", lib, "a", "b", "c")
	if _, err := s.Promote(e.ctx, "app", "1", e.expect("1"), target(tight), "staged", builds.Copy, "", "rm"); !errors.Is(err, quota.ErrExceeded) {
		t.Fatalf("promote past the hard quota: %v", err)
	}
	mu.Lock()
	if strings.Contains(logs.String(), "soft quota") {
		t.Errorf("a refused promotion logged a soft-quota crossing: %s", logs.String())
	}
	mu.Unlock()
	if _, err := s.Promote(e.ctx, "app", "1", e.expect("1"), target(soft), "staged", builds.Copy, "", "rm"); err != nil {
		t.Fatal(err)
	}
	mu.Lock()
	defer mu.Unlock()
	if !strings.Contains(logs.String(), "soft quota") {
		t.Errorf("a committed promotion did not log its soft-quota crossing: %q", logs.String())
	}
}

type lockedWriter struct {
	mu *sync.Mutex
	w  *strings.Builder
}

func (l lockedWriter) Write(p []byte) (int, error) {
	l.mu.Lock()
	defer l.mu.Unlock()
	return l.w.Write(p)
}
