// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

// TestTrivyDBOffRemovesAnEarlierImport: with no OSV URL and the Trivy DB off, the advisory refresh still runs, and
// removes what an earlier Trivy DB import left.
func TestTrivyDBOffRemovesAnEarlierImport(t *testing.T) {
	n := clusterWith(t, 1, func(c *config.Config) {
		c.Vulnerabilities.TrivyDB.Enabled = false
		c.Vulnerabilities.OSV.RefreshInterval = time.Second
	})[0]
	if n.app.Config.Vulnerabilities.OSV.URL != "" {
		t.Fatal("the test needs no OSV URL")
	}
	ctx := context.Background()
	for _, q := range []string{
		`INSERT INTO vuln_feeds (feed, etag, advisories, refreshed_at, checked_at, error)
			VALUES ('Trivy', 'oci:sha256:0|redhat', 1, now(), now(), '')`,
		`INSERT INTO vuln_advisories (id, aliases, summary, severity, score, modified, refs)
			VALUES ('trivy:CVE-2026-1000', '{CVE-2026-1000}', 'synthetic', 'high', 0, now(), '{}')`,
		`INSERT INTO vuln_affected (feed, advisory_id, ecosystem, name, data) VALUES ('Trivy', 'trivy:CVE-2026-1000',
			'Red Hat:9', 'openssl', '{"ecosystem":"Red Hat:9","name":"openssl","ranges":[]}')`,
	} {
		if _, err := n.app.Pool.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		var left int
		if err := n.app.Pool.QueryRow(ctx, `SELECT (SELECT count(*) FROM vuln_feeds WHERE feed = 'Trivy')
			+ (SELECT count(*) FROM vuln_advisories WHERE starts_with(id, 'trivy:'))
			+ (SELECT count(*) FROM vuln_affected WHERE feed = 'Trivy')`).Scan(&left); err != nil {
			t.Fatal(err)
		}
		if left == 0 {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("%d Trivy DB rows left", left)
		}
		time.Sleep(100 * time.Millisecond)
	}
}
