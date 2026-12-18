// SPDX-License-Identifier: Apache-2.0

package blob_test

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/blobcache"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage"
	fsdriver "github.com/infinitedepo/stashyard/internal/storage/fs"
)

var discard = slog.New(slog.DiscardHandler)

// everything makes every object and row eligible for GC regardless of age.
var everything = blob.GCOptions{Grace: -time.Hour}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256:" + hex.EncodeToString(s[:])
}

func setup(t *testing.T) (*blob.Store, *pgxpool.Pool, storage.Driver) {
	t.Helper()
	pool := dbtest.New(t)
	d, err := fsdriver.New(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return blob.NewStore(pool, d), pool, d
}

// addRepo inserts a repository to hang artifacts on.
func addRepo(t *testing.T, pool *pgxpool.Pool) int64 {
	t.Helper()
	var id int64
	err := pool.QueryRow(context.Background(),
		`INSERT INTO repositories (name, format, kind) VALUES ('r'||floor(random()*1e9)::text, 'generic', 'local') RETURNING id`).Scan(&id)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

// put ingests and commits content as an artifact at path.
func put(t *testing.T, s *blob.Store, pool *pgxpool.Pool, repo int64, path string, content []byte) {
	t.Helper()
	ctx := context.Background()
	u, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := s.Commit(ctx, tx, u); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size) VALUES ($1, $2, $3, $4)
			ON CONFLICT (repository_id, path) DO UPDATE SET blob_digest = excluded.blob_digest, size = excluded.size`,
			repo, path, u.Digest, u.Size)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

func read(t *testing.T, s *blob.Store, d string, size int64) []byte {
	t.Helper()
	rc, err := s.Open(context.Background(), d, size, 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(rc)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func countObjects(t *testing.T, d storage.Driver, prefix string) int {
	t.Helper()
	n := 0
	if err := d.List(context.Background(), prefix, func(storage.Info) error { n++; return nil }); err != nil {
		t.Fatal(err)
	}
	return n
}

func TestIngestCommitOpen(t *testing.T) {
	s, pool, d := setup(t)
	repo := addRepo(t, pool)
	content := []byte("hello stashyard")
	put(t, s, pool, repo, "a.txt", content)

	if got := read(t, s, digest(content), int64(len(content))); !bytes.Equal(got, content) {
		t.Errorf("read %q", got)
	}
	ok, err := s.Exists(context.Background(), digest(content))
	if err != nil || !ok {
		t.Errorf("Exists = %v, %v", ok, err)
	}
	if n := countObjects(t, d, "uploads/"); n != 0 {
		t.Errorf("%d temporary uploads left after commit", n)
	}

	// Same content again is deduplicated: still one object.
	put(t, s, pool, repo, "b.txt", content)
	if n := countObjects(t, d, "blobs/"); n != 1 {
		t.Errorf("%d blob objects, want 1 (dedup)", n)
	}
	if n := countObjects(t, d, "uploads/"); n != 0 {
		t.Errorf("%d temporary uploads left after dedup", n)
	}
}

func TestOpenRangeAndMissing(t *testing.T) {
	s, pool, _ := setup(t)
	content := []byte("0123456789")
	put(t, s, pool, addRepo(t, pool), "x", content)

	rc, err := s.Open(context.Background(), digest(content), 10, 3, 4)
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(rc)
	_ = rc.Close()
	if string(b) != "3456" {
		t.Errorf("range read %q", b)
	}

	_, err = s.Open(context.Background(), digest([]byte("nope")), 4, 0, -1)
	if !errors.Is(err, blob.ErrNotFound) {
		t.Errorf("Open missing: %v", err)
	}
}

func TestIngestExpectations(t *testing.T) {
	s, _, d := setup(t)
	ctx := context.Background()
	content := []byte("payload")

	if _, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Digest: digest([]byte("other")), Size: -1}); !errors.Is(err, blob.ErrDigestMismatch) {
		t.Errorf("digest mismatch: %v", err)
	}
	if _, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Size: 3}); !errors.Is(err, blob.ErrSizeMismatch) {
		t.Errorf("size mismatch: %v", err)
	}
	if _, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Size: -1, MaxSize: 3}); !errors.Is(err, blob.ErrTooLarge) {
		t.Errorf("too large: %v", err)
	}
	if _, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Digest: "md5:abc", Size: -1}); err == nil {
		t.Error("invalid expected digest should fail")
	}
	u, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Digest: digest(content), Size: int64(len(content)), MaxSize: 100})
	if err != nil {
		t.Fatalf("matching expectations: %v", err)
	}
	u.Discard(ctx)
	if n := countObjects(t, d, "uploads/"); n != 0 {
		t.Errorf("%d temporary uploads left after failures and discard", n)
	}
}

func TestCorruptionDetected(t *testing.T) {
	s, pool, d := setup(t)
	content := []byte("original content")
	put(t, s, pool, addRepo(t, pool), "x", content)
	// Corrupt the stored object behind the store's back.
	if _, err := d.Put(context.Background(), blob.Key(digest(content)), strings.NewReader("tampered content")); err != nil {
		t.Fatal(err)
	}
	rc, err := s.Open(context.Background(), digest(content), int64(len(content)), 0, -1)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rc.Close() }()
	if _, err := io.ReadAll(rc); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Errorf("reading corrupt blob: err = %v, want hash error", err)
	}
}

func TestCommitRollbackLeavesOrphanThatGCRemoves(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	u, err := s.Ingest(ctx, strings.NewReader("rolled back"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	errRollback := errors.New("rollback")
	err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
		if err := s.Commit(ctx, tx, u); err != nil {
			return err
		}
		return errRollback
	})
	if !errors.Is(err, errRollback) {
		t.Fatal(err)
	}
	if ok, _ := s.Exists(ctx, u.Digest); ok {
		t.Fatal("blob row visible after rollback")
	}
	if n := countObjects(t, d, "blobs/"); n != 1 {
		t.Fatalf("want the orphan object to exist before GC, got %d objects", n)
	}
	st, err := s.GC(ctx, everything, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Orphans != 1 || countObjects(t, d, "blobs/") != 0 {
		t.Errorf("GC stats %+v, %d objects left", st, countObjects(t, d, "blobs/"))
	}
}

func TestGC(t *testing.T) {
	s, pool, d := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	kept := []byte("referenced")
	dropped := []byte("unreferenced")
	put(t, s, pool, repo, "kept", kept)
	put(t, s, pool, repo, "dropped", dropped)
	if _, err := pool.Exec(ctx, "DELETE FROM artifacts WHERE path = 'dropped'"); err != nil {
		t.Fatal(err)
	}
	// A stale temporary upload.
	if _, err := d.Put(ctx, "uploads/stale", strings.NewReader("x")); err != nil {
		t.Fatal(err)
	}

	// An upload session idle past its lifetime, and a live one.
	old, err := s.StartSession(ctx, repo, "a")
	if err != nil {
		t.Fatal(err)
	}
	live, _ := s.StartSession(ctx, repo, "b")
	if _, err := pool.Exec(ctx, "UPDATE upload_sessions SET updated_at = now() - interval '13 hours' WHERE id = $1", old.ID); err != nil {
		t.Fatal(err)
	}

	// Within the grace period nothing goes but the expired session.
	st, err := s.GC(ctx, blob.GCOptions{Grace: time.Hour}, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Blobs != 0 || st.Uploads != 0 || st.Orphans != 0 || st.Sessions != 1 {
		t.Errorf("GC within grace deleted something: %+v", st)
	}
	if _, err := s.Session(ctx, repo, live.ID); err != nil {
		t.Errorf("live session: %v", err)
	}

	st, err = s.GC(ctx, everything, discard)
	if err != nil {
		t.Fatal(err)
	}
	if st.Blobs != 1 || st.Uploads != 1 || st.BytesFreed != int64(len(dropped)) || st.Errors != 0 {
		t.Errorf("GC stats = %+v", st)
	}
	if got := read(t, s, digest(kept), int64(len(kept))); !bytes.Equal(got, kept) {
		t.Error("referenced blob damaged")
	}
	if ok, _ := s.Exists(ctx, digest(dropped)); ok {
		t.Error("unreferenced blob row survived")
	}
	if _, err := d.Stat(ctx, blob.Key(digest(dropped))); !errors.Is(err, storage.ErrNotFound) {
		t.Error("unreferenced blob object survived")
	}
}

// TestCommitRacesGC hammers commits of the same content while GC runs, and checks that every committed artifact
// can be read afterwards: a GC must never delete an object a concurrent commit relies on.
func TestCommitRacesGC(t *testing.T) {
	s, pool, _ := setup(t)
	ctx := context.Background()
	repo := addRepo(t, pool)
	content := []byte("contended content")

	stop := make(chan struct{})
	var gcWG sync.WaitGroup
	gcWG.Go(func() {
		for {
			select {
			case <-stop:
				return
			default:
			}
			// Delete references so the blob is collectable whenever no commit holds it.
			_, _ = pool.Exec(ctx, "DELETE FROM artifacts")
			// Blobs are collectable at once; in-flight temporary uploads are not (as with the real 24h grace).
			if _, err := s.GC(ctx, blob.GCOptions{Grace: -time.Hour, UploadGrace: time.Hour}, discard); err != nil {
				t.Errorf("GC: %v", err)
				return
			}
		}
	})

	var wg sync.WaitGroup
	for i := range 40 {
		wg.Go(func() {
			path := fmt.Sprintf("p%d", i)
			u, err := s.Ingest(ctx, bytes.NewReader(content), blob.Expect{Size: -1})
			if err != nil {
				t.Error(err)
				return
			}
			err = pgx.BeginFunc(ctx, pool, func(tx pgx.Tx) error {
				if err := s.Commit(ctx, tx, u); err != nil {
					return err
				}
				_, err := tx.Exec(ctx, "INSERT INTO artifacts (repository_id, path, blob_digest, size) VALUES ($1, $2, $3, $4)",
					repo, path, u.Digest, u.Size)
				return err
			})
			if err != nil {
				t.Error(err)
				return
			}
			// Right after commit the bytes must be readable, even if GC runs concurrently: the commit refreshed
			// touched_at, and GC only removes blobs whose artifacts are gone.
			var still bool
			_ = pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM artifacts WHERE path = $1)", path).Scan(&still)
			if !still {
				return // our reference was deleted by the GC loop; nothing to assert
			}
			rc, err := s.Open(ctx, u.Digest, u.Size, 0, -1)
			if err != nil {
				// Only acceptable if the reference disappeared meanwhile.
				_ = pool.QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM artifacts WHERE path = $1)", path).Scan(&still)
				if still {
					t.Errorf("artifact %s committed but blob unreadable: %v", path, err)
				}
				return
			}
			_, _ = io.Copy(io.Discard, rc)
			_ = rc.Close()
		})
	}
	wg.Wait()
	close(stop)
	gcWG.Wait()

	// Final consistency: every remaining artifact's blob row and object exist.
	rows, err := pool.Query(ctx, "SELECT blob_digest, size FROM artifacts")
	if err != nil {
		t.Fatal(err)
	}
	type ref struct {
		d string
		n int64
	}
	refs, err := pgx.CollectRows(rows, func(r pgx.CollectableRow) (ref, error) {
		var x ref
		return x, r.Scan(&x.d, &x.n)
	})
	if err != nil {
		t.Fatal(err)
	}
	for _, r := range refs {
		if got := read(t, s, r.d, r.n); !bytes.Equal(got, content) {
			t.Errorf("artifact blob %s unreadable after race", r.d)
		}
	}
}

func TestValidDigest(t *testing.T) {
	if !blob.ValidDigest(digest([]byte("x"))) {
		t.Error("valid digest rejected")
	}
	for _, d := range []string{"", "sha256:", "sha256:XYZ", "sha512:" + strings.Repeat("a", 64), "sha256:" + strings.Repeat("A", 64)} {
		if blob.ValidDigest(d) {
			t.Errorf("ValidDigest(%q) = true", d)
		}
	}
}

func TestOpenThroughDiskCache(t *testing.T) {
	s, pool, d := setup(t)
	dir := t.TempDir()
	c, err := blobcache.Open(dir, 1<<20, discard)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.Close() })
	s.SetCache(c)
	ctx := context.Background()
	content := []byte("cached content")
	dg, size := digest(content), int64(len(content))
	put(t, s, pool, addRepo(t, pool), "x", content)

	read := func(off, n int64) ([]byte, error) {
		rc, err := s.Open(ctx, dg, size, off, n)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		return io.ReadAll(rc)
	}
	// A range read does not fill; a full read does.
	if b, err := read(2, 3); err != nil || string(b) != "che" {
		t.Fatalf("range read %q, %v", b, err)
	}
	if rc, ok := c.Get(dg, size, 0, -1); ok {
		_ = rc.Close()
		t.Fatal("a range read filled the cache")
	}
	if b, err := read(0, -1); err != nil || !bytes.Equal(b, content) {
		t.Fatalf("full read %q, %v", b, err)
	}
	// Now served from the cache even if the object store loses the object.
	if err := d.Delete(ctx, blob.Key(dg)); err != nil {
		t.Fatal(err)
	}
	if b, err := read(0, -1); err != nil || !bytes.Equal(b, content) {
		t.Fatalf("cached full read %q, %v", b, err)
	}
	if b, err := read(7, -1); err != nil || string(b) != "content" {
		t.Fatalf("cached range read %q, %v", b, err)
	}

	// A cached copy that went bad fails verification and is dropped, so the next read uses the object store.
	if _, err := d.Put(ctx, blob.Key(dg), bytes.NewReader(content)); err != nil {
		t.Fatal(err)
	}
	var cached string
	_ = filepath.WalkDir(dir, func(p string, e fs.DirEntry, _ error) error {
		if e != nil && !e.IsDir() && filepath.Base(p) == strings.TrimPrefix(dg, "sha256:") {
			cached = p
		}
		return nil
	})
	if cached == "" {
		t.Fatal("cached file not found")
	}
	if err := os.WriteFile(cached, []byte("tampered conten"+"t"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := read(0, -1); err == nil || !strings.Contains(err.Error(), "hashes to") {
		t.Fatalf("corrupt cached copy: err = %v, want hash error", err)
	}
	if rc, ok := c.Get(dg, size, 0, -1); ok {
		_ = rc.Close()
		t.Fatal("corrupt cached copy kept")
	}
	if b, err := read(0, -1); err != nil || !bytes.Equal(b, content) {
		t.Fatalf("read after dropping the corrupt copy %q, %v", b, err)
	}

	// OpenOnce reads in full without filling the cache.
	other := []byte("read once")
	put(t, s, pool, addRepo(t, pool), "y", other)
	rc, err := s.OpenOnce(ctx, digest(other), int64(len(other)))
	if err != nil {
		t.Fatal(err)
	}
	if b, err := io.ReadAll(rc); err != nil || !bytes.Equal(b, other) {
		t.Fatalf("OpenOnce read %q, %v", b, err)
	}
	_ = rc.Close()
	if rc, ok := c.Get(digest(other), int64(len(other)), 0, -1); ok {
		_ = rc.Close()
		t.Error("OpenOnce filled the cache")
	}
}
