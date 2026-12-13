// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"context"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// reportQueries counts the queries that read report rows.
type reportQueries struct{ n atomic.Int64 }

func (q *reportQueries) TraceQueryStart(ctx context.Context, _ *pgx.Conn, d pgx.TraceQueryStartData) context.Context {
	if strings.Contains(d.SQL, "LEFT JOIN artifact_vulns") {
		q.n.Add(1)
	}
	return ctx
}

func (q *reportQueries) TraceQueryEnd(context.Context, *pgx.Conn, pgx.TraceQueryEndData) {}

// TestSBOMQueriesDoNotScaleWithRejectedRows: a filtered SBOM reads its first page before writing anything (to
// answer 404 when nothing matches) and then writes that page, so artifacts a path-limited reader may not see cost
// no query each, whether or not anything matches.
func TestSBOMQueriesDoNotScaleWithRejectedRows(t *testing.T) {
	ctx := context.Background()
	base := dbtest.New(t)
	counter := &reportQueries{}
	cfg := base.Config().Copy()
	cfg.ConnConfig.Tracer = counter
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()

	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('many', 'npm', 'local') RETURNING id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err := pool.Exec(ctx, "INSERT INTO blobs (digest, size) VALUES ($1, 1)", digest); err != nil {
		t.Fatal(err)
	}
	// 500 versions of one package, of which the reader sees only the last.
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size, purl)
		SELECT $1, format('p/-/p-1.0.%s.tgz', lpad(i::text, 3, '0')), $2, 1, format('pkg:npm/p@1.0.%s', i)
		FROM generate_series(1, 500) AS i`, id, digest); err != nil {
		t.Fatal(err)
	}
	g := NewGate(NewStore(pool), nil, Options{})
	rp := &repo.Repository{ID: id, Name: "many", Format: "npm", Kind: repo.Local}
	onlyLast := func(p string) bool { return p == "p/-/p-1.0.500.tgz" }
	nothing := func(string) bool { return false }

	for _, tc := range []struct {
		name     string
		readable func(string) bool
		want     error
	}{{"one readable", onlyLast, nil}, {"none readable", nothing, ErrNoMatch}} {
		for _, format := range []string{CycloneDX, SPDX} {
			counter.n.Store(0)
			var buf bytes.Buffer
			err := g.WriteSBOM(ctx, &buf, rp, format, ReportFilter{Package: "pkg:npm/p", Readable: tc.readable})
			if err != tc.want { //nolint:errorlint // the sentinel itself
				t.Fatalf("%s, %s: %v, want %v", tc.name, format, err, tc.want)
			}
			if err == nil && !bytes.Contains(buf.Bytes(), []byte("pkg:npm/p@1.0.500")) {
				t.Errorf("%s, %s: the readable artifact is missing:\n%s", tc.name, format, buf.Bytes())
			}
			// Report reads 1,000 rows a query: all 500 in one.
			if n := counter.n.Load(); n != 1 {
				t.Errorf("%s, %s: %d queries for the report rows, want 1", tc.name, format, n)
			}
		}
	}
}
