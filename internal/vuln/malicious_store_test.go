// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// malRecord is a malicious-package report as the OpenSSF malicious-packages project publishes it in OSV's
// ecosystem exports: no severity, every version affected, the origins in database_specific.
func malRecord(id, ecosystem, name string, aliases ...string) map[string]any {
	return map[string]any{
		"id": id, "modified": "2026-11-01T00:00:00Z", "published": "2026-10-01T00:00:00Z", "schema_version": "1.5.0",
		"aliases": aliases, "summary": "Malicious code in " + name + " (" + ecosystem + ")",
		"details":    "\n---\n_-= Per source details. Do not edit below this line.=-_\n\nThe package runs a payload on install.",
		"references": []map[string]string{{"type": "WEB", "url": "https://example.org/" + id}},
		"affected": []map[string]any{{
			"package":           map[string]string{"ecosystem": ecosystem, "name": name},
			"ranges":            []map[string]any{{"type": "SEMVER", "events": []map[string]string{{"introduced": "0"}}}},
			"database_specific": map[string]any{"source": "https://example.org/osv/malicious/" + id + ".json"},
		}},
		"database_specific": map[string]any{"malicious-packages-origins": []map[string]any{{"source": "example-scanner",
			"sha256": "00", "import_time": "2026-10-01T00:00:00Z"}}},
	}
}

// TestMaliciousFromAirGappedDirectory: MAL reports in an export copied to a directory (air-gapped installs) are
// imported with the feed's other advisories, and block a download even with a policy that counts no severity.
func TestMaliciousFromAirGappedDirectory(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "npm"), 0o750); err != nil {
		t.Fatal(err)
	}
	export := zipOf(t, malRecord("MAL-2026-1234", "npm", "evil-pkg", "GHSA-evil-0000-0000"),
		osv("GHSA-35jh-r3h4-6jhm", []string{"CVE-2021-23337"}, "npm", "lodash", "HIGH",
			map[string]string{"introduced": "0"}, map[string]string{"fixed": "4.17.21"}))
	if err := os.WriteFile(filepath.Join(dir, "npm", "all.zip"), export, 0o600); err != nil {
		t.Fatal(err)
	}
	if changed, err := st.Refresh(ctx, vuln.FeedOptions{URL: "file://" + dir, Feeds: []string{"npm"}}); !changed || err != nil {
		t.Fatalf("directory refresh = %v, %v", changed, err)
	}

	g := vuln.NewGate(st, nil, vuln.Options{Policy: repo.VulnPolicy{Mode: repo.VulnBlock, Severities: []string{}}})
	fs := findings(t, g, "pkg:npm/evil-pkg@1.0.0")
	if len(fs) != 1 || fs[0].ID != "GHSA-evil-0000-0000" || !fs[0].Malicious || fs[0].Severity != vuln.Unknown {
		t.Fatalf("evil-pkg = %+v", fs)
	}
	if fs := findings(t, g, "pkg:npm/lodash@4.17.20"); len(fs) != 1 || fs[0].Malicious {
		t.Errorf("lodash = %+v", fs)
	}
	adv, err := st.GetAdvisory(ctx, "MAL-2026-1234")
	if err != nil || !adv.Malicious || adv.Summary != "Malicious code in evil-pkg (npm)" {
		t.Errorf("advisory = %+v, %v", adv, err)
	}
	if adv, err := st.GetAdvisory(ctx, "CVE-2021-23337"); err != nil || adv.Malicious {
		t.Errorf("ordinary advisory = %+v, %v", adv, err)
	}

	rp := &repo.Repository{Name: "npm-remote", Format: "npm", Kind: repo.Remote}
	for purl, blocked := range map[string]bool{"pkg:npm/evil-pkg@1.0.0": true, "pkg:npm/lodash@4.17.20": false} {
		d, err := g.Check(ctx, rp, &artifact.Artifact{Path: "x.tgz", PURL: purl})
		if err != nil || d.Blocked != blocked {
			t.Errorf("%s: blocked = %+v, %v; want %v", purl, d, err, blocked)
		}
	}
}
