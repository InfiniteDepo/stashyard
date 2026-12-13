// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
)

var updateGolden = flag.Bool("update", false, "rewrite the golden files in testdata/reports")

// TestReportGolden pins the CSV report and both SBOM formats of a small repository byte for byte: findings shared
// by several artifacts, an exception, a pending and a clean artifact, characters JSON escapes, and cells a
// spreadsheet would evaluate. Run with -update to rewrite the files after an intended change.
func TestReportGolden(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	digest := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	for _, c := range []string{"a", "b", "c", "d", "e"} {
		if _, err := pool.Exec(ctx, "INSERT INTO blobs (digest, size) VALUES ($1, 1)", digest(c)); err != nil {
			t.Fatal(err)
		}
	}
	var id, emptyID int64
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('golden', 'npm', 'local') RETURNING id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('empty', 'npm', 'local') RETURNING id").Scan(&emptyID); err != nil {
		t.Fatal(err)
	}
	critical := Finding{ID: "CVE-2024-0001", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}, Summary: `Prototype <pollution> & "escape"`,
		Severity: Critical, Score: 9.8, Fixed: []string{"1.0.1", "2.0.1"}}
	low := Finding{ID: "GHSA-low0-low0-low0", Summary: "Low impact", Severity: Low, Score: 2.1}
	formula := Finding{ID: "CVE-2024-0002", Summary: "=HYPERLINK(\"http://192.0.2.1\")", Severity: High}
	arts := []struct {
		path, purl, blob string
		findings         []Finding // nil: never evaluated
	}{
		{"@scope/b/-/b-2.0.0.tgz", "pkg:npm/%40scope/b@2.0.0", "b", []Finding{critical, formula}},
		{"a/-/a-1.0.0.tgz", "pkg:npm/a@1.0.0", "a", []Finding{critical, low}},
		{"a/-/a-1.0.1.tgz", "pkg:npm/a@1.0.1", "c", []Finding{low}},
		{"c/-/c-1.0.0.tgz", "pkg:npm/c@1.0.0", "d", nil},
		{"d/-/d \"quoted\" é.tgz", "pkg:npm/d@3.0.0", "e", []Finding{}},
		{"readme.txt", "", "e", nil}, // no package coordinates: in no report
	}
	for _, a := range arts {
		var purl any
		if a.purl != "" {
			purl = a.purl
		}
		var aid int64
		if err := pool.QueryRow(ctx, "INSERT INTO artifacts (repository_id, path, blob_digest, size, purl) VALUES ($1, $2, $3, 1, $4) RETURNING id",
			id, a.path, digest(a.blob), purl).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		if a.findings == nil {
			continue
		}
		data, _ := json.Marshal(a.findings)
		if _, err := pool.Exec(ctx, `INSERT INTO artifact_vulns (artifact_id, purl, generation, max_severity, findings, evaluated_at)
			VALUES ($1, $2, 1, $3, $4, '2026-01-02T03:04:05Z')`, aid, a.purl, maxSeverity(a.findings), data); err != nil {
			t.Fatal(err)
		}
	}
	// The critical finding of a 1.0.0 is accepted: that artifact is excepted, not failed.
	if _, err := pool.Exec(ctx, `INSERT INTO vuln_exceptions (repository, ecosystem, name, versions, advisories, reason, approver, expires_at)
		VALUES ('golden', 'npm', 'a', '1.0.0', '{CVE-2024-0001}', 'accepted', 'owner@example.com', '2099-01-01T00:00:00Z')`); err != nil {
		t.Fatal(err)
	}

	// A repository with known malicious packages (OpenSSF MAL-* reports): one named by its MAL id, affecting two
	// artifacts, one named by a GHSA it was merged with, and an ordinary finding beside them.
	var evilID int64
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('evil', 'npm', 'local') RETURNING id").Scan(&evilID); err != nil {
		t.Fatal(err)
	}
	mal := Finding{ID: "MAL-2026-0001", Summary: "Malicious code in evil-pkg", Severity: Unknown, Malicious: true}
	merged := Finding{ID: "GHSA-evil-evil-evil", Aliases: []string{"MAL-2026-0002"}, Summary: "Embedded malware",
		Severity: Critical, Score: 10, Malicious: true}
	for i, a := range []struct {
		path, purl string
		findings   []Finding
	}{
		{"evil-pkg/-/evil-pkg-1.0.0.tgz", "pkg:npm/evil-pkg@1.0.0", []Finding{mal, critical}},
		{"evil-pkg/-/evil-pkg-1.0.1.tgz", "pkg:npm/evil-pkg@1.0.1", []Finding{mal}},
		{"other/-/other-2.0.0.tgz", "pkg:npm/other@2.0.0", []Finding{merged}},
		{"safe/-/safe-1.0.0.tgz", "pkg:npm/safe@1.0.0", []Finding{low}},
	} {
		var aid int64
		if err := pool.QueryRow(ctx, "INSERT INTO artifacts (repository_id, path, blob_digest, size, purl) VALUES ($1, $2, $3, 1, $4) RETURNING id",
			evilID, a.path, digest([]string{"a", "b", "c", "d"}[i]), a.purl).Scan(&aid); err != nil {
			t.Fatal(err)
		}
		data, _ := json.Marshal(a.findings)
		if _, err := pool.Exec(ctx, `INSERT INTO artifact_vulns (artifact_id, purl, generation, max_severity, findings, evaluated_at)
			VALUES ($1, $2, 1, $3, $4, '2026-01-02T03:04:05Z')`, aid, a.purl, maxSeverity(a.findings), data); err != nil {
			t.Fatal(err)
		}
	}

	defer func(v string) { buildinfo.Version = v }(buildinfo.Version)
	buildinfo.Version = "1.2.3"
	g := NewGate(NewStore(pool), nil, Options{Policy: repo.VulnPolicy{Mode: repo.VulnBlock, Severities: []string{Critical, High}}})
	g.now = func() time.Time { return time.Date(2026, 3, 4, 5, 6, 7, 0, time.UTC) }
	golden := &repo.Repository{ID: id, Name: "golden", Format: "npm", Kind: repo.Local}
	empty := &repo.Repository{ID: emptyID, Name: "empty", Format: "npm", Kind: repo.Local}
	evil := &repo.Repository{ID: evilID, Name: "evil", Format: "npm", Kind: repo.Local}
	notB := func(p string) bool { return !strings.HasPrefix(p, "@scope/") }

	csvOf := func(rp *repo.Repository, f ReportFilter) func(*bytes.Buffer) error {
		return func(buf *bytes.Buffer) error { return g.WriteReport(ctx, buf, rp, f) }
	}
	sbomOf := func(rp *repo.Repository, format string, f ReportFilter) func(*bytes.Buffer) error {
		return func(buf *bytes.Buffer) error { return g.WriteSBOM(ctx, buf, rp, format, f) }
	}
	cases := map[string]func(*bytes.Buffer) error{
		"report.csv":                     csvOf(golden, ReportFilter{}),
		"report-failed.csv":              csvOf(golden, ReportFilter{FailedOnly: true}),
		"report-readable.csv":            csvOf(golden, ReportFilter{Readable: notB}),
		"report-empty.csv":               csvOf(empty, ReportFilter{}),
		"sbom-cyclonedx.json":            sbomOf(golden, CycloneDX, ReportFilter{}),
		"sbom-cyclonedx-package.json":    sbomOf(golden, CycloneDX, ReportFilter{Package: "pkg:npm/a"}),
		"sbom-cyclonedx-readable.json":   sbomOf(golden, CycloneDX, ReportFilter{Readable: notB}),
		"sbom-cyclonedx-empty.json":      sbomOf(empty, CycloneDX, ReportFilter{}),
		"sbom-cyclonedx-no-vulns.json":   sbomOf(golden, CycloneDX, ReportFilter{Package: "pkg:npm/d@3.0.0"}),
		"sbom-spdx.json":                 sbomOf(golden, SPDX, ReportFilter{}),
		"sbom-spdx-path.json":            sbomOf(golden, SPDX, ReportFilter{Path: "a/-/a-1.0.0.tgz"}),
		"sbom-spdx-empty.json":           sbomOf(empty, SPDX, ReportFilter{}),
		"sbom-spdx-package-version.json": sbomOf(golden, SPDX, ReportFilter{Package: "pkg:npm/@scope/b@2.0.0"}),
		"report-malicious.csv":           csvOf(evil, ReportFilter{}),
		"sbom-cyclonedx-malicious.json":  sbomOf(evil, CycloneDX, ReportFilter{}),
		"sbom-spdx-malicious.json":       sbomOf(evil, SPDX, ReportFilter{}),
	}
	// Once with the affected components of CycloneDX vulnerabilities in memory, once with each in the spool file.
	defer func(n int) { affectSpoolMemory = n }(affectSpoolMemory)
	for _, spool := range []int{affectSpoolMemory, 1} {
		affectSpoolMemory = spool
		for name, write := range cases {
			checkGolden(t, name, write)
		}
	}
	for _, f := range []ReportFilter{{Package: "pkg:npm/nothing"}, {Path: "nothing.tgz"}, {Path: "@scope/b/-/b-2.0.0.tgz", Readable: notB}} {
		var buf bytes.Buffer
		if err := g.WriteSBOM(ctx, &buf, golden, CycloneDX, f); err != ErrNoMatch || buf.Len() != 0 { //nolint:errorlint // the sentinel itself
			t.Errorf("SBOM of %+v: %v after %d bytes, want ErrNoMatch before any", f, err, buf.Len())
		}
	}
}

// checkGolden compares what write writes with testdata/reports/name, or with -update rewrites that file.
func checkGolden(t *testing.T, name string, write func(*bytes.Buffer) error) {
	t.Helper()
	var buf bytes.Buffer
	if err := write(&buf); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
	file := filepath.Join("testdata", "reports", name)
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(file), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(file, buf.Bytes(), 0o644); err != nil { //nolint:gosec // G306: test data
			t.Fatal(err)
		}
		return
	}
	want, err := os.ReadFile(file) //nolint:gosec // G304: a fixed test file
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(buf.Bytes(), want) {
		t.Errorf("%s differs from the golden file:\n%s", name, buf.Bytes())
	}
}
