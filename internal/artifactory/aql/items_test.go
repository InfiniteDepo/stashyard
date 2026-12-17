// SPDX-License-Identifier: Apache-2.0

package aql_test

import (
	"context"
	"log/slog"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/artifactory/aql"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// itemsWorld is a database with two repositories, r (local) and rc (remote), whose files the tests search.
type itemsWorld struct {
	pool   *pgxpool.Pool
	store  *artifact.Store
	r, rc  int64
	digest string
}

func newItemsWorld(t *testing.T) *itemsWorld {
	t.Helper()
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	blobs := blob.NewStore(pool, d)
	w := &itemsWorld{pool: pool, store: artifact.NewStore(pool, blobs, slog.New(slog.DiscardHandler))}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id`).Scan(&w.r); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, `INSERT INTO repositories (name, format, kind) VALUES ('rc', 'generic', 'remote') RETURNING id`).Scan(&w.rc); err != nil {
		t.Fatal(err)
	}
	u, err := blobs.Ingest(ctx, strings.NewReader("x"), blob.Expect{Size: -1})
	if err != nil {
		t.Fatal(err)
	}
	a, err := w.store.Put(ctx, w.r, "top.bin", u, artifact.PutOptions{})
	if err != nil {
		t.Fatal(err)
	}
	w.digest = a.Digest
	return w
}

// add stores files at paths in repository id, each of size, created a second after the one before.
func (w *itemsWorld) add(t *testing.T, id int64, size int64, paths ...string) {
	t.Helper()
	for i, p := range paths {
		if _, err := w.pool.Exec(context.Background(), `INSERT INTO artifacts (repository_id, path, blob_digest, size,
			created_at, updated_at, uploaded_by) VALUES ($1, $2, $3, $4, $5, $5, 'dana')`, id, p, w.digest, size,
			time.Date(2026, 1, 1, 0, 0, i, 0, time.UTC)); err != nil {
			t.Fatal(err)
		}
	}
}

// search runs a query over both repositories in pages of size page, filling in its repo leaves by name, and
// returns the paths found, as <repo id>:<path>.
func (w *itemsWorld) search(t *testing.T, query string, page int) string {
	t.Helper()
	q, err := aql.Parse(query)
	if err != nil {
		t.Fatalf("%s: %v", query, err)
	}
	names := map[string]int64{"r": w.r, "rc": w.rc, "rc-cache": w.rc}
	q.Criteria.Leaves(func(n *aql.Node) {
		if n.Field != "repo" {
			return
		}
		n.Repos = []int64{}
		for name, id := range names {
			if (n.Op == aql.OpEq || n.Op == aql.OpNe) && name == n.Value || (n.Op == aql.OpMatch || n.Op == aql.OpNmatch) && aql.Match(n.Value.(string), name) {
				n.Repos = append(n.Repos, id)
			}
		}
	})
	cond, args := aql.Compile(q, 3, "$1")
	iq := artifact.ItemQuery{Repos: []int64{w.r, w.rc}, Cond: cond, Args: args, Order: aql.SortExprs(q), Desc: q.Desc, Limit: page}
	var out []string
	for {
		items, err := w.store.Items(context.Background(), iq)
		if err != nil {
			t.Fatalf("%s: %v", query, err)
		}
		for _, it := range items {
			prefix := "r:"
			if it.RepositoryID == w.rc {
				prefix = "rc:"
			}
			out = append(out, prefix+it.Path)
			iq.After = it.Key
		}
		if len(items) < page {
			return strings.Join(out, " ")
		}
	}
}

// TestItems: compiled queries select what AQL means, in pages, in order: path is the folder ("." at the root), name
// the last segment, patterns take '*' and '?' only, and the CLI's shapes (exclusions, properties, the root) work.
func TestItems(t *testing.T) {
	w := newItemsWorld(t)
	w.add(t, w.r, 10, "a/one.bin", "a/b/two.bin", "a/b/c/three.txt", "a%/x.bin", "a_/y.bin", "ab/z.bin", "é/u.bin")
	w.add(t, w.rc, 20, "a/cached.bin", "dl/tool.bin")
	if _, err := w.pool.Exec(context.Background(), `INSERT INTO artifact_properties (artifact_id, key, value)
		SELECT id, 'team', CASE WHEN path LIKE 'a/b/%' THEN 'infra' ELSE 'web' END FROM artifacts WHERE path LIKE 'a/%'`); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ query, want string }{
		// jf rt download r/a/ (recursive): a/ and everything below it.
		{`items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"r","path":{"$match":"a"},"name":{"$match":"*"}}]},{"$and":[{"repo":"r","path":{"$match":"a/*"},"name":{"$match":"*"}}]}]})`,
			"r:a/b/c/three.txt r:a/b/two.bin r:a/one.bin"},
		// jf rt download r/a/ --recursive=false: a/ only.
		{`items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"r","path":"a","name":{"$match":"*"}}]}]})`, "r:a/one.bin"},
		// The root: path ".".
		{`items.find({"$or":[{"$and":[{"repo":"r","path":".","name":{"$match":"*"}}]}]})`, "r:top.bin"},
		{`items.find({"repo":"r","path":{"$match":"*"},"name":"top.bin"})`, "r:top.bin"},
		// Every repository, by pattern; a remote by its -cache key too.
		{`items.find({"repo":{"$match":"*"},"name":{"$match":"*cached*"}})`, "rc:a/cached.bin"},
		{`items.find({"repo":"rc-cache","path":{"$match":"*"}})`, "rc:a/cached.bin rc:dl/tool.bin"},
		{`items.find({"repo":{"$ne":"r"},"path":"dl"})`, "rc:dl/tool.bin"},
		// LIKE's own wildcards stand for themselves; '?' is one character, a multi-byte one included.
		{`items.find({"repo":"r","path":{"$match":"a%"}})`, "r:a%/x.bin"},
		{`items.find({"repo":"r","path":"a_"})`, "r:a_/y.bin"},
		{`items.find({"repo":"r","path":{"$match":"?"},"name":{"$match":"?.bin"}})`, "r:é/u.bin"},
		// Exclusions, as jf rt download --exclusions builds them.
		{`items.find({"$or":[{"path":{"$nmatch":"a/b*"},"name":{"$nmatch":"*.txt"}}],"$or":[{"$and":[{"repo":"r","path":{"$match":"a*"},"name":{"$match":"*"}}]}]})`,
			"r:a%/x.bin r:a/b/two.bin r:a/one.bin r:a_/y.bin r:ab/z.bin"},
		// --props and --exclude-props.
		{`items.find({"$and":[{"@team":"infra"}],"$or":[{"$and":[{"repo":"r","path":{"$match":"*"},"name":{"$match":"*"}}]}]})`,
			"r:a/b/c/three.txt r:a/b/two.bin"},
		{`items.find({"$or":[{"@team":{"$ne":"infra"}}],"$or":[{"$and":[{"repo":"r","path":{"$match":"a*"},"name":{"$match":"*"}}]}]})`,
			"r:a%/x.bin r:a/one.bin r:a_/y.bin r:ab/z.bin"},
		{`items.find({"repo":"r","@team":{"$match":"w*"}})`, "r:a/one.bin"},
		// Any property, as the CLI asks after a sorted or limited search.
		{`items.find({"$and":[{"repo":"r","path":{"$match":"a/b*"}},{"$or":[{"@*":{"$match":"*"}}]}]})`, "r:a/b/c/three.txt r:a/b/two.bin"},
		{`items.find({"repo":"r","path":{"$match":"a*"},"@*":{"$nmatch":"*"}})`, "r:a%/x.bin r:a_/y.bin r:ab/z.bin"},
		// Fields.
		{`items.find({"size":{"$gt":15}})`, "rc:a/cached.bin rc:dl/tool.bin"},
		{`items.find({"repo":"r","created":{"$gte":"2026-01-01T00:00:05Z"},"created_by":"dana"})`, "r:ab/z.bin r:é/u.bin"},
		{`items.find({"sha256":"` + strings.TrimPrefix(w.digest, "sha256:") + `","name":"top.bin"})`, "r:top.bin"},
		{`items.find({"sha256":{"$match":"` + w.digest[7:15] + `*"},"name":"top.bin"})`, "r:top.bin"},
		// type: files are all there is.
		{`items.find({"type":"folder"})`, ""},
		{`items.find({"type":"any","repo":"rc"})`, "rc:a/cached.bin rc:dl/tool.bin"},
		{`items.find({"type":{"$ne":"folder"},"repo":"rc","name":"tool.bin"})`, "rc:dl/tool.bin"},
		// Sorting, both ways, across pages.
		{`items.find({"repo":"r","path":{"$match":"a/*"}}).sort({"$desc":["name"]})`, "r:a/b/two.bin r:a/b/c/three.txt"},
		{`items.find({"path":{"$match":"a*"}}).sort({"$asc":["repo","created"]})`,
			"r:a/one.bin r:a/b/two.bin r:a/b/c/three.txt r:a%/x.bin r:a_/y.bin r:ab/z.bin rc:a/cached.bin"},
		// The members of an object in an $or are alternatives.
		{`items.find({"repo":"r","$or":[{"name":"one.bin","path":"ab"}]})`, "r:a/one.bin r:ab/z.bin"},
		{`items.find({"repo":"r","$and":[{"name":{"$match":"*.bin"},"path":"ab"}]})`, "r:ab/z.bin"},
	} {
		for _, page := range []int{1, 2, 100} {
			if got := w.search(t, c.query, page); got != c.want {
				t.Errorf("%s (pages of %d) = %q, want %q", c.query, page, got, c.want)
			}
		}
	}
}

// TestItemsUseTheIndex: the CLI's queries read the range of the folder they name from artifacts_repository_path_c
// (migration 0022), not the whole table.
func TestItemsUseTheIndex(t *testing.T) {
	w := newItemsWorld(t)
	ctx := context.Background()
	// Many files elsewhere, so the planner prefers the index, as it would on a real repository.
	if _, err := w.pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT $1::bigint, 'z/' || g, $3, 1 FROM generate_series(1, 20000) g
		UNION ALL SELECT $2::bigint, 'a/' || g, $3, 1 FROM generate_series(1, 20000) g`, w.r, w.rc, w.digest); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, "ANALYZE artifacts"); err != nil {
		t.Fatal(err)
	}
	for _, query := range []string{
		`items.find({"$or":[{"$and":[{"repo":"r","path":{"$match":"a/*"},"name":{"$match":"*"}}]}]})`,
		`items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"r","path":{"$match":"a"},"name":{"$match":"*"}}]},{"$and":[{"repo":"r","path":{"$match":"a/*"},"name":{"$match":"*"}}]}]}).sort({"$desc":["created"]})`,
	} {
		q, err := aql.Parse(query)
		if err != nil {
			t.Fatal(err)
		}
		q.Criteria.Leaves(func(n *aql.Node) {
			if n.Field == "repo" {
				n.Repos = []int64{w.r}
			}
		})
		cond, args := aql.Compile(q, 3, "$1")
		sql, all := artifact.ItemQuery{Repos: []int64{w.r, w.rc}, Cond: cond, Args: args, Order: aql.SortExprs(q),
			Desc: q.Desc, Limit: 1000}.SQL()
		rows, err := w.pool.Query(ctx, "EXPLAIN "+sql, all...)
		if err != nil {
			t.Fatal(err)
		}
		var lines []string
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				t.Fatal(err)
			}
			lines = append(lines, l)
		}
		rows.Close()
		text := strings.Join(lines, "\n")
		if !regexp.MustCompile(`artifacts_repository_path_c[\s\S]*Index Cond: .*\(\(path\)::text >= 'a`).MatchString(text) ||
			strings.Contains(text, "Seq Scan on artifacts") {
			t.Errorf("%s does not read a range of the index:\n%s", query, text)
		}
	}
}
