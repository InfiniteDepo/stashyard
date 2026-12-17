// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// TestListByteOrder: the files under a prefix, page by page, in byte order of their paths (not the database's
// collation, where "B" may sort before "a" and "a-b" between "a/" and "a0"), each once, and none of another
// repository's or from beside the prefix.
func TestListByteOrder(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	s := artifact.NewStore(pool, blob.NewStore(pool, d), slog.New(slog.DiscardHandler))
	paths := []string{"a/1", "a/B", "a/b", "a/é", "a/Z", "a/sub/c", "a/sub/C", "a/\U0010FFFF", "a-b/x", "a0", "ab/x", "a",
		"Z/a", "é/a", "b/a"}
	var repoID, other int64
	if err := pool.QueryRow(ctx, `WITH b AS (INSERT INTO blobs (digest, size) VALUES ($1, 1)),
		r AS (INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id),
		o AS (INSERT INTO repositories (name, format, kind) VALUES ('o', 'generic', 'local') RETURNING id),
		ins AS (INSERT INTO artifacts (repository_id, path, blob_digest, size)
			SELECT r.id, p, $1, 1 FROM r, unnest($2::text[]) p
			UNION ALL SELECT o.id, 'a/other', $1, 1 FROM o)
		SELECT r.id, o.id FROM r, o`, "sha256:"+strings.Repeat("cd", 32), paths).Scan(&repoID, &other); err != nil {
		t.Fatal(err)
	}
	for _, prefix := range []string{"a/", "a/sub/", "", "é/", "nothing/"} {
		var want []string
		for _, p := range paths {
			if strings.HasPrefix(p, prefix) {
				want = append(want, p)
			}
		}
		slices.Sort(want) // Go compares strings bytewise: COLLATE "C"
		for _, size := range []int{1, 2, 1000} {
			var got []string
			after := ""
			for {
				page, err := s.ListByteOrder(ctx, repoID, prefix, after, size)
				if err != nil {
					t.Fatal(err)
				}
				for _, a := range page {
					if a.RepositoryID != repoID {
						t.Fatalf("%q: a file of repository %d", prefix, a.RepositoryID)
					}
					got = append(got, a.Path)
					after = a.Path
				}
				if len(page) < size {
					break
				}
			}
			if !slices.Equal(got, want) {
				t.Errorf("prefix %q, pages of %d: %q, want %q", prefix, size, got, want)
			}
		}
	}
}

// TestListByteOrderPlan: whatever the limit, and with the plan PostgreSQL makes for the values or the generic one a
// prepared statement switches to, a page is read by a range of artifacts_repository_path_c bounded on both sides by
// the folder (one side for the whole repository), already in order: no sort, no other index, no sequential scan, so
// a folder of 10 files in a repository of 100,000 costs those 10.
func TestListByteOrderPlan(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	var repoID int64
	if err := pool.QueryRow(ctx, `WITH b AS (INSERT INTO blobs (digest, size) VALUES ($1, 1)),
		r AS (INSERT INTO repositories (name, format, kind) VALUES ('r', 'generic', 'local') RETURNING id),
		ins AS (INSERT INTO artifacts (repository_id, path, blob_digest, size)
			SELECT r.id, 'big/' || g, $1, 1 FROM r, generate_series(1, 100000) g
			UNION ALL SELECT r.id, 'small/' || g, $1, 1 FROM r, generate_series(1, 10) g)
		SELECT id FROM r`, "sha256:"+strings.Repeat("ef", 32)).Scan(&repoID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, "ANALYZE artifacts"); err != nil {
		t.Fatal(err)
	}
	conn, err := pool.Acquire(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Release()
	explain := func(mode, stmt string, args []any) string {
		t.Helper()
		if _, err := conn.Exec(ctx, "SET plan_cache_mode = "+mode); err != nil {
			t.Fatal(err)
		}
		lits := make([]string, len(args))
		for i, a := range args {
			switch v := a.(type) {
			case string:
				lits[i] = "'" + strings.ReplaceAll(v, "'", "''") + "'"
			default:
				lits[i] = fmt.Sprint(v)
			}
		}
		rows, err := conn.Query(ctx, "EXPLAIN EXECUTE "+stmt+"("+strings.Join(lits, ", ")+")")
		if err != nil {
			t.Fatal(err)
		}
		var plan []string
		for rows.Next() {
			var l string
			if err := rows.Scan(&l); err != nil {
				t.Fatal(err)
			}
			plan = append(plan, l)
		}
		if err := rows.Err(); err != nil {
			t.Fatal(err)
		}
		return strings.Join(plan, "\n")
	}
	// EXPLAIN shows the index's expression, path COLLATE "C", as (path)::text.
	bounded := regexp.MustCompile(`Index Cond: \(\(repository_id = .*\(\(path\)::text >= [^)]+\) AND \(\(path\)::text < `)
	lower := regexp.MustCompile(`Index Cond: \(\(repository_id = .*\(\(path\)::text >= [^)]+\)`)
	for i, prefix := range []string{"small/", "big/", ""} {
		q, _ := artifact.ListByteOrderQuery(repoID, prefix, "", 1)
		types := "bigint, text, int, text"
		if prefix != "" {
			types += ", text"
		}
		stmt := fmt.Sprintf("list_%d", i)
		if _, err := conn.Exec(ctx, "PREPARE "+stmt+" ("+types+") AS "+q); err != nil {
			t.Fatal(err)
		}
		for _, mode := range []string{"force_generic_plan", "force_custom_plan"} {
			for _, limit := range []int{1, 1000} {
				_, args := artifact.ListByteOrderQuery(repoID, prefix, "", limit)
				text := explain(mode, stmt, args)
				want := bounded
				if prefix == "" {
					want = lower
				}
				if !strings.Contains(text, "artifacts_repository_path_c") || !want.MatchString(text) ||
					strings.Contains(text, "Sort") || strings.Contains(text, "Seq Scan") ||
					strings.Contains(text, "artifacts_pkey") {
					t.Errorf("prefix %q, %s, limit %d: not a bounded, ordered range of artifacts_repository_path_c:\n%s",
						prefix, mode, limit, text)
				}
			}
		}
	}
}
