// SPDX-License-Identifier: Apache-2.0

package aql_test

import (
	"context"
	"log/slog"
	"regexp"
	"strconv"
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

// TestItemsBrief: a brief query finds the same files, in the same pages, with only their ID, repository and path;
// and without a criterion on the blob, PostgreSQL leaves the join to blobs out of it.
func TestItemsBrief(t *testing.T) {
	ctx := context.Background()
	w := newItemsWorld(t)
	w.add(t, w.r, 10, "a/one.bin", "a/b/two.bin", "c/three.txt")
	for _, query := range []string{`items.find({"name":{"$match":"*.bin"}})`, `items.find({"actual_sha1":{"$ne":""}})`} {
		q, err := aql.Parse(query)
		if err != nil {
			t.Fatal(err)
		}
		cond, args := aql.Compile(q, 3, "$1")
		var got [2][]string
		for i, brief := range []bool{false, true} {
			iq := artifact.ItemQuery{Repos: []int64{w.r}, Cond: cond, Args: args, Limit: 1, Brief: brief}
			for {
				items, err := w.store.Items(ctx, iq)
				if err != nil {
					t.Fatalf("%s: %v", query, err)
				}
				for _, it := range items {
					if it.ID == 0 || it.RepositoryID != w.r || brief && (it.Size != 0 || it.Digest != "" || it.SHA1 != "") ||
						!brief && (it.Size == 0 || it.Digest == "") {
						t.Errorf("%s, brief %v: %+v", query, brief, it)
					}
					got[i] = append(got[i], it.Path)
				}
				if len(items) < iq.Limit {
					break
				}
				iq.After = items[len(items)-1].Key
			}
		}
		if strings.Join(got[0], " ") != strings.Join(got[1], " ") || len(got[0]) == 0 {
			t.Errorf("%s: %v in full, %v brief", query, got[0], got[1])
		}
	}
	q, _ := aql.Parse(`items.find({"name":{"$match":"*.bin"}})`)
	cond, args := aql.Compile(q, 3, "$1")
	sql, all := artifact.ItemQuery{Repos: []int64{w.r}, Cond: cond, Args: args, Limit: 10, Brief: true}.SQL()
	rows, err := w.pool.Query(ctx, "EXPLAIN "+sql, all...)
	if err != nil {
		t.Fatal(err)
	}
	defer rows.Close()
	for rows.Next() {
		var l string
		if err := rows.Scan(&l); err != nil {
			t.Fatal(err)
		}
		if strings.Contains(l, "blobs") {
			t.Errorf("a brief query by name reads blobs: %s", l)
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

// TestItemsByChecksum: an actual_sha1 or actual_md5 $eq (the checksum search, and AQL) finds the files of the blobs
// with that checksum through blobs_sha1 or blobs_md5 (migration 0024), then their files in the repositories searched
// through artifacts_blob_digest_repository: with the plan made for the values and with the generic one a prepared
// statement switches to, never a scan of blobs or of artifacts. The generic plan holds a scan of blobs for an empty
// value (files whose checksum is not known yet) behind a one-time filter on the parameter: it must never run.
func TestItemsByChecksum(t *testing.T) {
	w := newItemsWorld(t)
	ctx := context.Background()
	// 20,000 blobs with known checksums, one of the files in r and rc each, and 5,000 blobs not backfilled yet.
	if _, err := w.pool.Exec(ctx, `WITH b AS (INSERT INTO blobs (digest, size, sha1, md5)
			SELECT 'sha256:' || encode(sha256(g::text::bytea), 'hex'), 1, md5(g::text) || left(md5('x' || g), 8),
				md5('m' || g) FROM generate_series(1, 20000) g
			UNION ALL SELECT 'sha256:' || encode(sha256(('n' || g)::bytea), 'hex'), 1, NULL, NULL
				FROM generate_series(1, 5000) g)
		INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT $1::bigint, 'f/' || g, 'sha256:' || encode(sha256(g::text::bytea), 'hex'), 1 FROM generate_series(1, 20000) g
		UNION ALL SELECT $2::bigint, 'c/' || g, 'sha256:' || encode(sha256(g::text::bytea), 'hex'), 1 FROM generate_series(1, 20000) g`,
		w.r, w.rc); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, "ANALYZE blobs; ANALYZE artifacts"); err != nil {
		t.Fatal(err)
	}
	sha1 := func(g int) string {
		var s string
		if err := w.pool.QueryRow(ctx, `SELECT md5($1::int::text) || left(md5('x' || $1::int::text), 8)`, g).Scan(&s); err != nil {
			t.Fatal(err)
		}
		return s
	}
	var md5 string
	if err := w.pool.QueryRow(ctx, `SELECT md5('m77')`).Scan(&md5); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ query, want string }{
		{`items.find({"actual_sha1":"` + sha1(42) + `"})`, "r:f/42 rc:c/42"},
		{`items.find({"original_sha1":"` + sha1(42) + `","repo":"rc"})`, "rc:c/42"},
		{`items.find({"actual_md5":"` + md5 + `"})`, "r:f/77 rc:c/77"},
		{`items.find({"actual_sha1":"` + strings.Repeat("0", 40) + `"})`, ""},
	} {
		if got := w.search(t, c.query, 100); got != c.want {
			t.Errorf("%s = %q, want %q", c.query, got, c.want)
		}
	}

	conn, err := w.pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	for i, c := range []struct{ field, value, index string }{
		{"actual_sha1", sha1(42), "blobs_sha1"},
		{"actual_md5", md5, "blobs_md5"},
	} {
		q, err := aql.Parse(`items.find({"` + c.field + `":"` + c.value + `"})`)
		if err != nil {
			t.Fatal(err)
		}
		cond, args := aql.Compile(q, 3, "$1")
		sql, _ := artifact.ItemQuery{Repos: []int64{w.r, w.rc}, Cond: cond, Args: args, Limit: 1000}.SQL()
		stmt := "by_checksum_" + string(rune('a'+i))
		if _, err := conn.Exec(ctx, "PREPARE "+stmt+" (bigint[], int, text) AS "+sql); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"force_generic_plan", "force_custom_plan"} {
			if _, err := conn.Exec(ctx, "SET plan_cache_mode = "+mode); err != nil {
				t.Fatal(err)
			}
			rows, err := conn.Query(ctx, "EXPLAIN (ANALYZE, COSTS OFF, TIMING OFF) EXECUTE "+stmt+"('{"+itoa(w.r)+","+itoa(w.rc)+"}', 1000, '"+c.value+"')")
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
			ranScan := false
			for _, l := range lines {
				ranScan = ranScan || strings.Contains(l, "Seq Scan") && !strings.Contains(l, "(never executed)")
			}
			if !strings.Contains(text, c.index) || !strings.Contains(text, "artifacts_blob_digest_repository") || ranScan {
				t.Errorf("%s, %s: not by %s and artifacts_blob_digest_repository:\n%s", c.field, mode, c.index, text)
			}
		}
	}
}

// TestItemsByEmptyOrGivenChecksum: an $eq on actual_sha1, actual_md5 or sha256 compiles to the same SQL for every
// value (FuzzAQL), and still means what the value says: a checksum finds the files with it, and an empty sha1 or md5
// finds the files whose checksum is not known yet (the backfill has not reached their blob), as the general form's
// coalesce did; an empty sha256 finds nothing, since every blob has one.
func TestItemsByEmptyOrGivenChecksum(t *testing.T) {
	w := newItemsWorld(t)
	ctx := context.Background()
	known, unknown := "sha256:"+strings.Repeat("1", 64), "sha256:"+strings.Repeat("2", 64)
	sha1, md5 := strings.Repeat("a", 40), strings.Repeat("b", 32)
	if _, err := w.pool.Exec(ctx, `INSERT INTO blobs (digest, size, sha1, md5) VALUES ($1, 1, $2, $3), ($4, 1, NULL, NULL)`,
		known, sha1, md5, unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		VALUES ($1, 'known.bin', $2, 1), ($3, 'unknown.bin', $4, 1)`, w.r, known, w.rc, unknown); err != nil {
		t.Fatal(err)
	}
	if _, err := w.pool.Exec(ctx, `UPDATE blobs SET sha1 = $2, md5 = $3 WHERE digest = $1`, w.digest,
		strings.Repeat("c", 40), strings.Repeat("d", 32)); err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct{ query, want string }{
		{`items.find({"actual_sha1":"` + sha1 + `"})`, "r:known.bin"},
		{`items.find({"actual_sha1":""})`, "rc:unknown.bin"},
		{`items.find({"original_sha1":""})`, "rc:unknown.bin"},
		{`items.find({"actual_md5":"` + md5 + `"})`, "r:known.bin"},
		{`items.find({"actual_md5":""})`, "rc:unknown.bin"},
		{`items.find({"sha256":"` + strings.Repeat("1", 64) + `"})`, "r:known.bin"},
		{`items.find({"sha256":""})`, ""},
		{`items.find({"$or":[{"sha256":"` + strings.Repeat("1", 64) + `"},{"actual_sha1":""}]})`, "r:known.bin rc:unknown.bin"},
		{`items.find({"$or":[{"sha256":"00"},{"actual_sha1":"` + sha1 + `"}]})`, "r:known.bin"},
	} {
		if got := w.search(t, c.query, 100); got != c.want {
			t.Errorf("%s = %q, want %q", c.query, got, c.want)
		}
	}
	// The SQL of an empty and a given checksum is the same.
	for _, field := range []string{"actual_sha1", "actual_md5", "sha256"} {
		sqlOf := func(v string) string {
			q, err := aql.Parse(`items.find({"` + field + `":"` + v + `"})`)
			if err != nil {
				t.Fatal(err)
			}
			sql, _ := aql.Compile(q, 3, "$1")
			return sql
		}
		if a, b := sqlOf(""), sqlOf("ab"); a != b {
			t.Errorf("%s: the SQL depends on the value:\n%s\n%s", field, a, b)
		}
	}
}

func itoa(n int64) string { return strconv.FormatInt(n, 10) }
