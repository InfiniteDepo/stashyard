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

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
	repousage "github.com/infinitedepo/stashyard/internal/usage"
)

type usage struct{ artifacts, bytes, trashItems, trashBytes int64 }

// counted returns the usage of the repository, checked against a full recount, before and after folding the
// pending deltas.
func counted(t *testing.T, pool *pgxpool.Pool, repoID int64) usage {
	t.Helper()
	ctx := context.Background()
	var want usage
	if err := pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM artifacts WHERE repository_id = $1),
		(SELECT coalesce(sum(size), 0) FROM artifacts WHERE repository_id = $1),
		(SELECT count(*) FROM trash WHERE repository_id = $1),
		(SELECT coalesce(sum(size), 0) FROM trash WHERE repository_id = $1)`, repoID).
		Scan(&want.artifacts, &want.bytes, &want.trashItems, &want.trashBytes); err != nil {
		t.Fatal(err)
	}
	read := func(when string) {
		t.Helper()
		got, _, err := repousage.Of(ctx, pool, repoID)
		if err != nil {
			t.Fatal(err)
		}
		if u := (usage{got.Artifacts, got.Bytes, got.TrashItems, got.TrashBytes}); u != want {
			t.Fatalf("usage %s %+v, recount %+v", when, u, want)
		}
	}
	read("before folding")
	// Another fold may hold the lock for a moment (Fold then returns at once); fold until none is pending.
	for i := 0; ; i++ {
		if _, err := repousage.Fold(ctx, pool); err != nil {
			t.Fatal(err)
		}
		var pending int
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM repository_usage_delta`).Scan(&pending); err != nil {
			t.Fatal(err)
		}
		if pending == 0 {
			break
		}
		if i == 100 {
			t.Fatalf("%d deltas left after folding", pending)
		}
		time.Sleep(10 * time.Millisecond)
	}
	read("after folding")
	return want
}

func newRepo(t *testing.T, pool *pgxpool.Pool, name, config string) int64 {
	t.Helper()
	var id int64
	if err := pool.QueryRow(context.Background(), `INSERT INTO repositories (name, format, kind, config)
		VALUES ($1, 'generic', 'local', $2) RETURNING id`, name, config).Scan(&id); err != nil {
		t.Fatal(err)
	}
	return id
}

// TestUsageCounters: the counters follow uploads, overwrites, links, deletes, the trash and repository deletion,
// with content shared between repositories counted in each.
func TestUsageCounters(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	r1, r2 := newRepo(t, pool, "one", "{}"), newRepo(t, pool, "two", "{}")
	put := func(repo int64, p, content string, overwrite bool) *artifact.Artifact {
		t.Helper()
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Put(ctx, repo, p, u, artifact.PutOptions{Overwrite: overwrite})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	if u := counted(t, pool, r1); u != (usage{}) {
		t.Fatalf("new repository = %+v", u)
	}
	a := put(r1, "a", "12345", false)
	put(r1, "b", "123", false)
	if u := counted(t, pool, r1); u != (usage{artifacts: 2, bytes: 8}) {
		t.Errorf("after uploads = %+v", u)
	}
	put(r1, "a", "1234567890", true) // overwrite: same count, new size
	if u := counted(t, pool, r1); u != (usage{artifacts: 2, bytes: 13}) {
		t.Errorf("after overwrite = %+v", u)
	}
	put(r1, "a", "1234567890", true) // the same content again changes nothing
	// The same content in another repository, by link: counted there too (logical bytes).
	if _, err := s.Link(ctx, r2, "copy", a.Digest, artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if u := counted(t, pool, r2); u != (usage{artifacts: 1, bytes: 5}) {
		t.Errorf("linked = %+v", u)
	}
	// Downloads, holds and metadata changes leave the counters alone.
	s.RecordDownload(a.ID)
	if err := s.FlushDownloads(ctx); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetLegalHold(ctx, r1, "b", true); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SetLegalHold(ctx, r1, "b", false); err != nil {
		t.Fatal(err)
	}
	if u := counted(t, pool, r1); u != (usage{artifacts: 2, bytes: 13}) {
		t.Errorf("after downloads and holds = %+v", u)
	}
	// A row moved to another repository moves both its size and its count.
	for _, move := range [][2]int64{{r1, r2}, {r2, r1}} {
		if _, err := pool.Exec(ctx, `UPDATE artifacts SET repository_id = $2 WHERE repository_id = $1 AND path = 'b'`,
			move[0], move[1]); err != nil {
			t.Fatal(err)
		}
		counted(t, pool, r1)
		counted(t, pool, r2)
	}
	// Moving to the trash and purging it, as cleanup does, in one statement each.
	if _, err := pool.Exec(ctx, `WITH d AS (DELETE FROM artifacts WHERE repository_id = $1 AND path = 'b' RETURNING *)
		INSERT INTO trash (repository_id, path, blob_digest, size, content_type, metadata, created_at, updated_at,
			expires_at, deleted_by) SELECT repository_id, path, blob_digest, size, content_type, metadata, created_at,
			updated_at, now() + interval '1 day', 'test' FROM d`, r1); err != nil {
		t.Fatal(err)
	}
	if u := counted(t, pool, r1); u != (usage{artifacts: 1, bytes: 10, trashItems: 1, trashBytes: 3}) {
		t.Errorf("after trashing = %+v", u)
	}
	if _, err := pool.Exec(ctx, `DELETE FROM trash WHERE repository_id = $1`, r1); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, r1, "a"); err != nil {
		t.Fatal(err)
	}
	if u := counted(t, pool, r1); u != (usage{}) {
		t.Errorf("after deletes = %+v", u)
	}
	if u := counted(t, pool, r2); u != (usage{artifacts: 1, bytes: 5}) {
		t.Errorf("the other repository = %+v", u)
	}
	// Deleting a repository drops its row with it.
	if _, err := pool.Exec(ctx, `DELETE FROM repositories WHERE id = $1`, r2); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM repository_usage WHERE repository_id = $1`, r2).Scan(&n); err != nil || n != 0 {
		t.Errorf("usage rows of a deleted repository = %d, %v", n, err)
	}
}

// TestHardQuota: an upload that would go over a hard limit is refused and leaves nothing behind; freeing space or
// writing internal files still works.
func TestHardQuota(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	r := newRepo(t, pool, "q", `{"local":{"quota":{"hardBytes":10,"hardArtifacts":3,"softBytes":8}}}`)
	put := func(p, content string, opts artifact.PutOptions) error {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Put(ctx, r, p, u, opts)
		return err
	}
	if err := put("a", "123456", artifact.PutOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
	if err := put("b", "12345", artifact.PutOptions{}); !errors.Is(err, quota.ErrExceeded) {
		t.Fatalf("over the byte limit: %v", err)
	}
	if _, err := s.Get(ctx, r, "b"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("refused upload stored: %v", err)
	}
	if err := put("b", "1234", artifact.PutOptions{}); err != nil { // exactly at the limit
		t.Fatal(err)
	}
	if err := put("a", "12", artifact.PutOptions{Overwrite: true}); err != nil { // shrinking
		t.Fatal(err)
	}
	if err := put("c", "1", artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if err := put("d", "1", artifact.PutOptions{}); !errors.Is(err, quota.ErrExceeded) {
		t.Errorf("over the artifact limit: %v", err)
	}
	// A new internal file is checked like an upload; rewriting one in place is counted but never refused.
	if err := put("index", "12345678", artifact.PutOptions{Internal: true}); !errors.Is(err, quota.ErrExceeded) {
		t.Errorf("new internal file over the limit: %v", err)
	}
	if err := s.Delete(ctx, r, "c"); err != nil {
		t.Fatal(err)
	}
	if err := put("index", "1", artifact.PutOptions{Internal: true}); err != nil {
		t.Fatal(err)
	}
	if err := put("index", "12345678", artifact.PutOptions{Internal: true, Overwrite: true}); err != nil {
		t.Errorf("internal rewrite refused: %v", err)
	}
	if u := counted(t, pool, r); u != (usage{artifacts: 3, bytes: 14}) {
		t.Errorf("usage = %+v", u)
	}
	// Over the limits now (the internal file), a delete and a smaller overwrite still work; growth does not.
	if err := put("index", "1234567", artifact.PutOptions{Internal: true, Overwrite: true}); err != nil {
		t.Error(err)
	}
	if err := put("a", "123", artifact.PutOptions{Overwrite: true}); !errors.Is(err, quota.ErrExceeded) {
		t.Errorf("growing while over: %v", err)
	}
	if err := put("a", "1", artifact.PutOptions{Overwrite: true}); err != nil {
		t.Errorf("shrinking while over: %v", err)
	}
	if err := s.Delete(ctx, r, "index"); err != nil {
		t.Fatal(err)
	}
	var soft bool
	if err := pool.QueryRow(ctx, `SELECT soft_exceeded FROM repository_usage WHERE repository_id = $1`, r).Scan(&soft); err != nil || !soft {
		t.Errorf("soft_exceeded = %v, %v", soft, err)
	}
}

// TestHardQuotaConcurrentNodes: uploads racing on two nodes (two pools on one database), while the usage deltas
// are folded, never take a repository over its hard limit, however they interleave.
func TestHardQuotaConcurrentNodes(t *testing.T) {
	ctx := context.Background()
	url := dbtest.New(t).Config().ConnString() // migrated
	dir := t.TempDir()
	var stores []*artifact.Store
	var blobStores []*blob.Store
	var pools []*pgxpool.Pool
	for range 2 {
		pool, err := pgxpool.New(ctx, url)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(pool.Close)
		d, _ := fs.New(dir)
		b := blob.NewStore(pool, d)
		pools, blobStores = append(pools, pool), append(blobStores, b)
		stores = append(stores, artifact.NewStore(pool, b, slog.New(slog.DiscardHandler)))
	}
	const limit, size, uploads = 1000, 100, 40 // room for 10 of 40
	r := newRepo(t, pools[0], "race", fmt.Sprintf(`{"local":{"quota":{"hardBytes":%d}}}`, limit))
	var (
		wg              sync.WaitGroup
		mu              sync.Mutex
		stored, refused int
	)
	// Folding runs throughout, as the usage job would on either node.
	foldCtx, stopFolding := context.WithCancel(ctx)
	folded := make(chan struct{})
	go func() {
		defer close(folded)
		for i := 0; foldCtx.Err() == nil; i++ {
			if _, err := repousage.Fold(foldCtx, pools[i%2]); err != nil && foldCtx.Err() == nil {
				t.Error(err)
			}
		}
	}()
	for i := range uploads {
		wg.Add(1)
		go func() {
			defer wg.Done()
			n := i % 2
			u, err := blobStores[n].Ingest(ctx, strings.NewReader(fmt.Sprintf("%0*d", size, i)), blob.Expect{Size: size})
			if err != nil {
				t.Error(err)
				return
			}
			_, err = stores[n].Put(ctx, r, fmt.Sprintf("f%d", i), u, artifact.PutOptions{})
			mu.Lock()
			defer mu.Unlock()
			switch {
			case err == nil:
				stored++
			case errors.Is(err, quota.ErrExceeded):
				refused++
			default:
				t.Error(err)
			}
		}()
	}
	wg.Wait()
	stopFolding()
	<-folded
	u := counted(t, pools[0], r)
	if stored != limit/size || refused != uploads-limit/size || u.bytes != limit {
		t.Errorf("stored %d, refused %d, usage %+v", stored, refused, u)
	}
}
