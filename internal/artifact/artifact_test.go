// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"errors"
	"log/slog"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
	"github.com/jackc/pgx/v5"
)

func TestArtifacts(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	ingest := func(content string) *blob.Upload {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	a, err := s.Put(ctx, repoID, "dir/a.txt", ingest("one"), artifact.PutOptions{ContentType: "text/plain"})
	if err != nil {
		t.Fatal(err)
	}
	if a.Size != 3 || a.ContentType != "text/plain" || !blob.ValidDigest(a.Digest) {
		t.Errorf("Put = %+v", a)
	}
	if _, err := s.Put(ctx, repoID, "dir/a.txt", ingest("two"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrExists) {
		t.Errorf("overwrite without permission: %v", err)
	}
	b, err := s.Put(ctx, repoID, "dir/a.txt", ingest("three"), artifact.PutOptions{Overwrite: true})
	if err != nil || b.Size != 5 || b.ContentType != "application/octet-stream" {
		t.Errorf("overwrite = %+v, %v", b, err)
	}
	if _, err := s.Put(ctx, repoID, "../x", ingest("x"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrInvalidPath) {
		t.Errorf("bad path: %v", err)
	}
	_, _ = s.Put(ctx, repoID, "dir/b.txt", ingest("b"), artifact.PutOptions{})
	_, _ = s.Put(ctx, repoID, "other/c.txt", ingest("c"), artifact.PutOptions{})

	got, err := s.Get(ctx, repoID, "dir/a.txt")
	if err != nil || got.Digest != b.Digest {
		t.Errorf("Get = %+v, %v", got, err)
	}
	list, err := s.List(ctx, repoID, "dir/", "", 10)
	if err != nil || len(list) != 2 || list[0].Path != "dir/a.txt" {
		t.Errorf("List = %v, %v", list, err)
	}
	list, _ = s.List(ctx, repoID, "dir/", "dir/a.txt", 10)
	if len(list) != 1 || list[0].Path != "dir/b.txt" {
		t.Errorf("List after = %v", list)
	}

	s.RecordDownload(got.ID)
	s.RecordDownload(got.ID)
	if err := s.FlushDownloads(ctx); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for {
		g, _ := s.Get(ctx, repoID, "dir/a.txt")
		if g.DownloadCount == 2 && g.LastDownloadedAt != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("download not recorded")
		}
		time.Sleep(10 * time.Millisecond)
	}

	if err := s.Delete(ctx, repoID, "dir/a.txt"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Get(ctx, repoID, "dir/a.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("Get deleted: %v", err)
	}
	if err := s.Delete(ctx, repoID, "dir/a.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("Delete twice: %v", err)
	}
}

func TestValidatePath(t *testing.T) {
	for _, p := range []string{"a", "a/b.c", "com/example/app-1.0.jar", "@scope/pkg", "with space/ok"} {
		if err := artifact.ValidatePath(p); err != nil {
			t.Errorf("ValidatePath(%q) = %v", p, err)
		}
	}
	for _, p := range []string{"", "/a", "a/", "a//b", "./a", "a/..", "a\\b", "a\x00b", "a\nb", strings.Repeat("x", 1025)} {
		if err := artifact.ValidatePath(p); err == nil {
			t.Errorf("ValidatePath(%q) = nil", p)
		}
	}
}

func TestProperties(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	put := func(path, content string) *artifact.Artifact {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		a, err := s.Put(ctx, repoID, path, u, artifact.PutOptions{Overwrite: true})
		if err != nil {
			t.Fatal(err)
		}
		return a
	}
	a := put("a.txt", "a")
	put("b.txt", "b")

	if _, err := s.SetProperties(ctx, repoID, "missing.txt", map[string]string{"k": "v"}); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("missing artifact: %v", err)
	}
	for _, bad := range []map[string]string{{"": "v"}, {"-k": "v"}, {"k k": "v"}, {"k": "\x00"}, {"k": "\xff"},
		{strings.Repeat("k", 129): "v"}} {
		if _, err := s.SetProperties(ctx, repoID, "a.txt", bad); !errors.Is(err, artifact.ErrInvalidProperty) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	c, err := s.SetProperties(ctx, repoID, "a.txt", map[string]string{"qa": "passed", "team:owner": "web", "empty": ""})
	if err != nil || len(c.Set) != 3 || len(c.Removed) != 0 {
		t.Fatalf("set = %+v, %v", c, err)
	}
	c, err = s.MergeProperties(ctx, repoID, "a.txt", map[string]string{"qa": "failed", "team:owner": "web"}, []string{"empty", "absent"})
	if err != nil || len(c.Set) != 1 || c.Set["qa"] != "failed" || len(c.Removed) != 1 || c.Removed[0] != "empty" {
		t.Errorf("merge = %+v, %v", c, err)
	}
	if c, _ := s.MergeProperties(ctx, repoID, "a.txt", nil, nil); !c.Empty() {
		t.Errorf("empty merge = %+v", c)
	}
	if _, err := s.MergeProperties(ctx, repoID, "a.txt", nil, []string{"bad key"}); !errors.Is(err, artifact.ErrInvalidProperty) {
		t.Errorf("bad remove key: %v", err)
	}
	props, err := s.Properties(ctx, a.ID)
	if err != nil || len(props) != 2 || props["qa"] != "failed" {
		t.Errorf("properties = %v, %v", props, err)
	}

	hits := func(q string, m ...string) int {
		var ms []artifact.PropertyMatch
		for _, x := range m {
			pm, err := artifact.ParsePropertyMatch(x)
			if err != nil {
				t.Fatal(err)
			}
			ms = append(ms, pm)
		}
		h, err := s.Search(ctx, []int64{repoID}, q, ms, 10)
		if err != nil {
			t.Fatal(err)
		}
		return len(h)
	}
	for _, tc := range []struct {
		q    string
		m    []string
		want int
	}{{"", nil, 2}, {"a.", nil, 1}, {"", []string{"qa"}, 1}, {"", []string{"qa=failed"}, 1}, {"", []string{"qa=passed"}, 0},
		{"", []string{"qa", "team:owner=web"}, 1}, {"b.", []string{"qa"}, 0}, {"", []string{"qa="}, 0}} {
		if got := hits(tc.q, tc.m...); got != tc.want {
			t.Errorf("search %q %v = %d, want %d", tc.q, tc.m, got, tc.want)
		}
	}
	if _, err := artifact.ParsePropertyMatch("bad key=v"); err == nil {
		t.Error("bad key parsed")
	}
	if _, err := artifact.ParsePropertyMatch("k=" + strings.Repeat("v", artifact.MaxPropertyValue+1)); !errors.Is(err, artifact.ErrInvalidProperty) {
		t.Errorf("over-long filter value: %v", err)
	}

	list, more, err := s.ListProperties(ctx, repoID, "", 10, nil)
	if err != nil || more || len(list) != 1 || list[0].Path != "a.txt" {
		t.Errorf("list = %+v, %v, %v", list, more, err)
	}
	// Paging with a filter: rows the filter rejects never reach the page, however small it is.
	for _, p := range []string{"c1.txt", "c2.txt", "c3.txt", "c4.txt"} {
		put(p, p)
		if _, err := s.SetProperties(ctx, repoID, p, map[string]string{"k": "v"}); err != nil {
			t.Fatal(err)
		}
	}
	odd := func(p string) bool { return p == "c1.txt" || p == "c3.txt" }
	var got []string
	for after, pages := "", 0; pages < 10; pages++ {
		page, more, err := s.ListProperties(ctx, repoID, after, 1, odd)
		if err != nil {
			t.Fatal(err)
		}
		for _, ps := range page {
			got = append(got, ps.Path)
		}
		if !more {
			break
		}
		after = page[len(page)-1].Path
	}
	if strings.Join(got, ",") != "c1.txt,c3.txt" {
		t.Errorf("filtered pages = %v", got)
	}
	// New content drops the properties; a delete removes them with the artifact.
	put("a.txt", "a2")
	if props, _ := s.Properties(ctx, a.ID); len(props) != 0 {
		t.Errorf("properties after new content = %v", props)
	}
	if _, err := s.SetProperties(ctx, repoID, "b.txt", map[string]string{"k": "v"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Delete(ctx, repoID, "b.txt"); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := pool.QueryRow(ctx, `SELECT count(*) FROM artifact_properties
		WHERE artifact_id NOT IN (SELECT id FROM artifacts WHERE path LIKE 'c%')`).Scan(&n); err != nil || n != 0 {
		t.Errorf("rows left = %d, %v", n, err)
	}
}

type countHook struct{ inTx, committed int }

func (h *countHook) InTx(context.Context, pgx.Tx, artifact.Change) error { h.inTx++; return nil }
func (h *countHook) Committed()                                          { h.committed++ }

// TestPutSameContentAgain: a client that retries an upload whose commit it never saw acknowledged (a failover, a
// dropped connection) finds it stored. In a repository that does not allow overwrites, the same content at the same
// path is not a conflict and changes nothing: no event, no usage. Other content is still refused.
func TestPutSameContentAgain(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	hook := &countHook{}
	s.SetHook(hook)
	var repoID int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	ingest := func(content string) *blob.Upload {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	state := func() (n, size, delta int64) {
		t.Helper()
		if err := pool.QueryRow(ctx, `SELECT count(*), coalesce(sum(size), 0)::bigint FROM artifacts`).Scan(&n, &size); err != nil {
			t.Fatal(err)
		}
		if err := pool.QueryRow(ctx, `SELECT coalesce(sum(artifacts), 0)::bigint FROM repository_usage_delta WHERE repository_id = $1`,
			repoID).Scan(&delta); err != nil {
			t.Fatal(err)
		}
		return n, size, delta
	}

	a, err := s.Put(ctx, repoID, "a.txt", ingest("one"), artifact.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	n0, size0, delta0 := state()
	b, err := s.Put(ctx, repoID, "a.txt", ingest("one"), artifact.PutOptions{})
	if err != nil || b.ID != a.ID || b.Digest != a.Digest {
		t.Errorf("Put of the same content again = %+v, %v; want the stored %+v", b, err, a)
	}
	if _, err := s.Link(ctx, repoID, "a.txt", a.Digest, artifact.PutOptions{}); err != nil {
		t.Errorf("Link of the same blob again: %v", err)
	}
	if n, size, delta := state(); n != n0 || size != size0 || delta != delta0 {
		t.Errorf("after the same content again: %d artifacts of %d bytes, usage delta %d; want %d, %d, %d",
			n, size, delta, n0, size0, delta0)
	}
	if hook.inTx != 1 || hook.committed != 1 {
		t.Errorf("hook saw %d changes, %d commits; want the first upload only", hook.inTx, hook.committed)
	}
	if _, err := s.Put(ctx, repoID, "a.txt", ingest("two"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrExists) {
		t.Errorf("other content without overwrite: %v; want ErrExists", err)
	}
	if hook.inTx != 1 {
		t.Errorf("hook saw %d changes; want 1", hook.inTx)
	}
}
