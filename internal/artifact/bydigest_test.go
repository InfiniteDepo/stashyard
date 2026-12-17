// SPDX-License-Identifier: Apache-2.0

package artifact_test

import (
	"context"
	"fmt"
	"log/slog"
	"regexp"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/storage/fs"
)

// TestByDigestGenericPlan: pgx prepares ByDigest's statement, and after five executions PostgreSQL may run it with a
// generic plan, made without the values. That plan must still look each repository up with both the digest and the
// repository in the index condition, so 2,000 copies of the content in a repository not asked for, among 102,000
// files, are never read.
// The answer is the same through many executions: ordered by id, up to the limit, a repository named twice counted
// once.
func TestByDigestGenericPlan(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	d, _ := fs.New(t.TempDir())
	s := artifact.NewStore(pool, blob.NewStore(pool, d), slog.New(slog.DiscardHandler))
	digest := "sha256:" + strings.Repeat("ab", 32)
	var mine, other int64
	if err := pool.QueryRow(ctx, `WITH b AS (INSERT INTO blobs (digest, size) VALUES ($1, 1)),
		m AS (INSERT INTO repositories (name, format, kind) VALUES ('mine', 'generic', 'local') RETURNING id),
		o AS (INSERT INTO repositories (name, format, kind) VALUES ('other', 'generic', 'local') RETURNING id)
		SELECT m.id, o.id FROM m, o`, digest).Scan(&mine, &other); err != nil {
		t.Fatal(err)
	}
	// As in any real table, many other contents: 100,000 files of their own, older (lower ids) than the copies below,
	// so a plan that walks the primary key in id order reads all of them before the first copy.
	if _, err := pool.Exec(ctx, `WITH b AS (INSERT INTO blobs (digest, size)
			SELECT 'sha256:' || encode(sha256(g::text::bytea), 'hex'), 1 FROM generate_series(1, 100000) g RETURNING digest)
		INSERT INTO artifacts (repository_id, path, blob_digest, size) SELECT $1::bigint, 'f/' || b.digest, b.digest, 1
		FROM b`, other); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT $2::bigint, 'copy/' || g, $1, 1 FROM generate_series(1, 2000) g
		UNION ALL SELECT $3::bigint, 'a/' || g, $1, 1 FROM generate_series(1, 3) g`, digest, other, mine); err != nil {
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
	if _, err := conn.Exec(ctx, "PREPARE by_digest (text, bigint[], int) AS "+artifact.ByDigestSQL); err != nil {
		t.Fatal(err)
	}
	explain := func(mode string, repo int64, limit int) string {
		t.Helper()
		if _, err := conn.Exec(ctx, "SET plan_cache_mode = "+mode); err != nil {
			t.Fatal(err)
		}
		rows, err := conn.Query(ctx, fmt.Sprintf("EXPLAIN EXECUTE by_digest('%s', ARRAY[%d]::bigint[], %d)", digest, repo, limit))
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
	// Generic or custom, any limit, either repository: the digest and the repository in the index condition, and
	// never a walk of the primary key in id order (which, for a small limit, the planner may prefer, expecting an
	// early match; here it would read the 100,000 older files first).
	indexCond := regexp.MustCompile(`Index Cond: \(\(blob_digest = (\$1|'[^']+'::text)\) AND \(repository_id = `)
	for _, mode := range []string{"force_generic_plan", "force_custom_plan"} {
		for _, repo := range []int64{mine, other} {
			for _, limit := range []int{1, 2, 10, 1000} {
				text := explain(mode, repo, limit)
				if !indexCond.MatchString(text) || !strings.Contains(text, "artifacts_blob_digest_repository") ||
					strings.Contains(text, "artifacts_pkey") || regexp.MustCompile(`Filter: .*repository_id`).MatchString(text) {
					t.Errorf("%s, repository %d, limit %d: ByDigest does not look the digest and the repository up in the index:\n%s",
						mode, repo, limit, text)
				}
			}
		}
	}

	for i := range 8 { // past the five executions after which a generic plan may be chosen
		got, err := s.ByDigest(ctx, digest, []int64{mine, mine}, 2)
		if err != nil || len(got) != 2 || got[0].ID >= got[1].ID || got[0].RepositoryID != mine || got[1].RepositoryID != mine {
			t.Fatalf("execution %d: ByDigest = %v, %v", i, got, err)
		}
	}
	all, err := s.ByDigest(ctx, digest, []int64{other, mine}, 0)
	if err != nil || len(all) != 1000 || all[0].RepositoryID != other {
		t.Fatalf("ByDigest of both repositories = %d files, %v", len(all), err)
	}
	for i := 1; i < len(all); i++ {
		if all[i-1].ID >= all[i].ID {
			t.Fatalf("ByDigest is not ordered by id at %d", i)
		}
	}
}
