// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// TestReportFilterNeedsNoSecondConnection: the path filter of a report (a path-limited reader's permissions) may
// query the database itself, as a permission policy reload does. The report must not hold its own query's
// connection meanwhile: with a pool of one connection, that would wait forever.
func TestReportFilterNeedsNoSecondConnection(t *testing.T) {
	ctx := context.Background()
	pool, err := db.Open(ctx, db.Config{URL: dbtest.New(t).Config().ConnString(), MaxConns: 1})
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close(pool)

	digest := "sha256:" + strings.Repeat("a", 64)
	if _, err := pool.Exec(ctx, "INSERT INTO blobs (digest, size) VALUES ($1, 1)", digest); err != nil {
		t.Fatal(err)
	}
	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('r', 'npm', 'local') RETURNING id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"a", "b", "c"} {
		if _, err := pool.Exec(ctx, "INSERT INTO artifacts (repository_id, path, blob_digest, size, purl) VALUES ($1, $2, $3, 1, $4)",
			id, p, digest, "pkg:npm/"+p+"@1.0.0"); err != nil {
			t.Fatal(err)
		}
	}

	// The report gets 20 seconds; the filter's query waits for a connection as long as the report lets it.
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	g := vuln.NewGate(vuln.NewStore(pool), nil, vuln.Options{})
	var filterErr error
	readable := func(path string) bool {
		var one int
		if err := pool.QueryRow(ctx, "SELECT 1").Scan(&one); err != nil {
			filterErr = err
			return false
		}
		return path != "b"
	}
	rows, err := g.Report(ctx, &repo.Repository{ID: id, Name: "r", Format: "npm", Kind: repo.Local}, "", 0,
		vuln.ReportFilter{Readable: readable})
	if err != nil || filterErr != nil {
		t.Fatalf("report: %v; the filter's query: %v", err, filterErr)
	}
	if len(rows) != 2 || rows[0].Path != "a" || rows[1].Path != "c" {
		t.Errorf("rows = %+v", rows)
	}
}
