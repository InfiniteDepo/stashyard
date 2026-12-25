// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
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
	// By package URL prefix: case-sensitive, wildcards taken literally, newest first.
	for path, purl := range map[string]string{"a.txt": "pkg:npm/lodash@4.17.21", "b.txt": "pkg:npm/lodash-es@1"} {
		if _, err := pool.Exec(ctx, "UPDATE artifacts SET purl = $1, updated_at = now() - interval '1 hour' * length($1) WHERE repository_id = $2 AND path = $3",
			purl, repoID, path); err != nil {
			t.Fatal(err)
		}
	}
	for prefix, want := range map[string]string{"pkg:npm/lodash@": "a.txt", "pkg:npm/lodash": "b.txt,a.txt",
		"pkg:npm/Lodash@": "", "pkg:npm/lodash_es@": "", "pkg:npm/%@": ""} {
		hits, err := s.ByPURLPrefix(ctx, []int64{repoID}, prefix, 10)
		if err != nil {
			t.Fatal(err)
		}
		var got []string
		for _, h := range hits {
			got = append(got, h.Path)
		}
		if strings.Join(got, ",") != want {
			t.Errorf("by purl prefix %q = %v, want %s", prefix, got, want)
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
// dropped connection) finds it stored. The same file again (content, content type, metadata, package coordinates
// and uploader) is not a conflict and changes nothing: no event, no usage, with or without overwrites allowed. A
// file that differs in any of them is still refused where overwrites are not allowed, and overwrites where they are.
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
		if err := pool.QueryRow(ctx, `SELECT count(*) FROM repository_usage_delta WHERE repository_id = $1`,
			repoID).Scan(&delta); err != nil {
			t.Fatal(err)
		}
		return n, size, delta
	}
	opts := func(overwrite bool) artifact.PutOptions {
		return artifact.PutOptions{Overwrite: overwrite, ContentType: "text/plain", Metadata: json.RawMessage(`{"k": 1}`),
			Package: &artifact.Package{PURL: "pkg:generic/a@1"}, UploadedBy: "alice"}
	}
	differs := map[string]func(*artifact.PutOptions){
		"content type": func(o *artifact.PutOptions) { o.ContentType = "application/zip" },
		"metadata":     func(o *artifact.PutOptions) { o.Metadata = json.RawMessage(`{"k": 2}`) },
		"package":      func(o *artifact.PutOptions) { o.Package = &artifact.Package{PURL: "pkg:generic/a@2"} },
		"uploader":     func(o *artifact.PutOptions) { o.UploadedBy = "bob" },
	}

	for _, overwrite := range []bool{false, true} {
		path := fmt.Sprintf("a-%v.txt", overwrite)
		a, err := s.Put(ctx, repoID, path, ingest("one"), opts(overwrite))
		if err != nil {
			t.Fatal(err)
		}
		events := hook.inTx
		n0, size0, delta0 := state()
		b, err := s.Put(ctx, repoID, path, ingest("one"), opts(overwrite))
		if err != nil || b.ID != a.ID || b.Digest != a.Digest || !b.UpdatedAt.Equal(a.UpdatedAt) {
			t.Errorf("overwrite %v: the same file again = %+v, %v; want the stored %+v", overwrite, b, err, a)
		}
		o := opts(overwrite)
		o.Metadata = json.RawMessage(`{"k":1}`) // the same JSON, written differently
		if _, err := s.Link(ctx, repoID, path, a.Digest, o); err != nil {
			t.Errorf("overwrite %v: Link of the same file again: %v", overwrite, err)
		}
		if n, size, delta := state(); n != n0 || size != size0 || delta != delta0 {
			t.Errorf("overwrite %v: after the same file again: %d artifacts of %d bytes, %d usage deltas; want %d, %d, %d",
				overwrite, n, size, delta, n0, size0, delta0)
		}
		if hook.inTx != events || hook.committed != hook.inTx {
			t.Errorf("overwrite %v: the same file again recorded %d events", overwrite, hook.inTx-events)
		}

		for what, change := range differs {
			o := opts(overwrite)
			change(&o)
			events := hook.inTx
			_, err := s.Link(ctx, repoID, path, a.Digest, o)
			switch {
			case !overwrite && !errors.Is(err, artifact.ErrExists):
				t.Errorf("same content, other %s, no overwrites: %v; want ErrExists", what, err)
			case !overwrite && hook.inTx != events:
				t.Errorf("same content, other %s, no overwrites: recorded an event", what)
			case overwrite && (err != nil || hook.inTx != events+1):
				t.Errorf("same content, other %s, overwrites allowed: %v, %d events; want an overwrite", what, err, hook.inTx-events)
			}
			if overwrite { // put the first file back for the next case
				if _, err := s.Link(ctx, repoID, path, a.Digest, opts(true)); err != nil {
					t.Fatal(err)
				}
			}
		}
		if _, err := s.Put(ctx, repoID, path, ingest("two"), opts(overwrite)); overwrite != (err == nil) ||
			!overwrite && !errors.Is(err, artifact.ErrExists) {
			t.Errorf("overwrite %v: other content: %v", overwrite, err)
		}
	}
}

// Properties given with WithDeployProperties commit with the file, in its transaction: a write that fails stores
// neither, and the same file again still sets them.
func TestDeployProperties(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	s := artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))
	var repoID, other int64
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('o', 'generic', 'local') RETURNING id`).Scan(&other); err != nil {
		t.Fatal(err)
	}
	ingest := func(content string) *blob.Upload {
		u, err := blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: -1})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	props := func(path string) map[string]string {
		t.Helper()
		a, err := s.Get(ctx, repoID, path)
		if err != nil {
			t.Fatal(err)
		}
		p, err := s.Properties(ctx, a.ID)
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	with := artifact.WithDeployProperties(ctx, map[string]string{"build.name": "app", "qa": "passed"})
	a, err := s.Put(with, repoID, "a.txt", ingest("one"), artifact.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	if got := props("a.txt"); len(got) != 2 || got["qa"] != "passed" {
		t.Errorf("after Put = %v", got)
	}
	// The same file again, with other properties: they replace the old ones.
	if _, err := s.Put(artifact.WithDeployProperties(ctx, map[string]string{"qa": "failed"}), repoID, "a.txt",
		ingest("one"), artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := props("a.txt"); len(got) != 1 || got["qa"] != "failed" {
		t.Errorf("after the same file again = %v", got)
	}
	// Without them, Put leaves the properties alone.
	if _, err := s.Put(ctx, repoID, "a.txt", ingest("one"), artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	if got := props("a.txt"); got["qa"] != "failed" {
		t.Errorf("after a Put without properties = %v", got)
	}
	// A write that is refused stores neither the file nor its properties.
	if _, err := s.Put(artifact.WithDeployProperties(ctx, map[string]string{"qa": "x"}), repoID, "a.txt", ingest("three"),
		artifact.PutOptions{}); !errors.Is(err, artifact.ErrExists) {
		t.Fatalf("refused Put: %v", err)
	}
	if got := props("a.txt"); got["qa"] != "failed" {
		t.Errorf("after a refused Put = %v", got)
	}
	// Invalid properties fail the write, in its transaction.
	bad := artifact.WithDeployProperties(ctx, map[string]string{"bad key": "x"})
	if _, err := s.Put(bad, repoID, "b.txt", ingest("b"), artifact.PutOptions{}); !errors.Is(err, artifact.ErrInvalidProperty) {
		t.Fatalf("invalid properties: %v", err)
	}
	if _, err := s.Get(ctx, repoID, "b.txt"); !errors.Is(err, artifact.ErrNotFound) {
		t.Errorf("the file of a write with invalid properties was stored: %v", err)
	}
	// Link too.
	if _, err := s.Link(with, other, "copy.txt", a.Digest, artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	c, _ := s.Get(ctx, other, "copy.txt")
	if p, _ := s.Properties(ctx, c.ID); p["build.name"] != "app" {
		t.Errorf("after Link = %v", p)
	}

	// ByDigest finds the files of a content in the repositories named only, ordered by id, up to the limit.
	both, err := s.ByDigest(ctx, a.Digest, []int64{repoID, other}, 0)
	if err != nil || len(both) != 2 || both[0].ID >= both[1].ID {
		t.Fatalf("ByDigest = %v, %v", both, err)
	}
	if first, err := s.ByDigest(ctx, a.Digest, []int64{repoID, other}, 1); err != nil || len(first) != 1 ||
		first[0].ID != both[0].ID {
		t.Errorf("ByDigest, limit 1 = %v, %v", first, err)
	}
	if only, err := s.ByDigest(ctx, a.Digest, []int64{other}, 0); err != nil || len(only) != 1 ||
		only[0].RepositoryID != other {
		t.Errorf("ByDigest in %d = %v, %v", other, only, err)
	}
	if none, err := s.ByDigest(ctx, a.Digest, nil, 0); err != nil || len(none) != 0 {
		t.Errorf("ByDigest in no repository = %v, %v", none, err)
	}
	if none, err := s.ByDigest(ctx, "sha256:"+strings.Repeat("0", 64), []int64{repoID, other}, 10); err != nil || len(none) != 0 {
		t.Errorf("ByDigest of nothing = %v, %v", none, err)
	}
}
