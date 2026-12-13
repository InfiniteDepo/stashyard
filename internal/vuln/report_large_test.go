// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"runtime/metrics"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// largeArtifacts is more than the 100,000 artifacts reports were once capped at.
const largeArtifacts = 120_000

// largeHeapCeiling bounds the live heap a report may add, whatever the size of the repository: a page of rows, the
// distinct vulnerabilities and the in-memory part of the CycloneDX spool. Holding the reports of this repository
// in memory takes several times as much.
const largeHeapCeiling = 32 << 20

// TestReportLargeRepositoryBoundedMemory writes the CSV report and both SBOMs of a repository of 120,000 artifacts
// (two thirds with two findings each, among 40 advisories) and checks that they are complete and that the live
// heap stays under largeHeapCeiling while they are written. The live heap is read after each garbage collection
// (runtime/metrics /gc/heap/live:bytes), which garbage does not inflate; the collector runs often so that the
// reading follows the reports closely.
func TestReportLargeRepositoryBoundedMemory(t *testing.T) {
	if testing.Short() {
		t.Skip("writes about 160 MB of reports of 120,000 artifacts")
	}
	ctx := context.Background()
	pool := dbtest.New(t)
	var id int64
	if err := pool.QueryRow(ctx, "INSERT INTO repositories (name, format, kind) VALUES ('large', 'npm', 'local') RETURNING id").Scan(&id); err != nil {
		t.Fatal(err)
	}
	digest := "sha256:" + fmt.Sprintf("%064d", 0)
	if _, err := pool.Exec(ctx, "INSERT INTO blobs (digest, size) VALUES ($1, 1)", digest); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO artifacts (repository_id, path, blob_digest, size, purl)
		SELECT $1, format('pkg-%s/-/pkg-%s-1.0.0.tgz', lpad(i::text, 6, '0'), lpad(i::text, 6, '0')), $2, 1,
			format('pkg:npm/pkg-%s@1.0.0', lpad(i::text, 6, '0'))
		FROM generate_series(1, $3::int) AS i`, id, digest, largeArtifacts); err != nil {
		t.Fatal(err)
	}
	// Artifacts whose number is not a multiple of 3 have two findings: CVE-2025-<n%40> (high) and GHSA-<(n+7)%40>.
	if _, err := pool.Exec(ctx, `INSERT INTO artifact_vulns (artifact_id, purl, generation, max_severity, findings)
		SELECT a.id, a.purl, 1, 'high', jsonb_build_array(
			jsonb_build_object('id', format('CVE-2025-%s', n % 40), 'severity', 'high', 'score', 7.5,
				'summary', 'A summary long enough to look like a real one, repeated for every affected artifact',
				'fixed', jsonb_build_array('1.0.1')),
			jsonb_build_object('id', format('GHSA-%s', (n + 7) % 40), 'severity', 'low', 'aliases', jsonb_build_array('CVE-2025-9999')))
		FROM (SELECT id, purl, substring(path from 5 for 6)::int AS n FROM artifacts WHERE repository_id = $1) a
		WHERE a.n % 3 <> 0`, id); err != nil {
		t.Fatal(err)
	}
	g := NewGate(NewStore(pool), nil, Options{})
	rp := &repo.Repository{ID: id, Name: "large", Format: "npm", Kind: repo.Local}
	withFindings := largeArtifacts - largeArtifacts/3

	defer debug.SetGCPercent(debug.SetGCPercent(10))
	measure := func(name string, write func(io.Writer) error) []byte {
		t.Helper()
		f, err := os.CreateTemp(t.TempDir(), "report-*")
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = f.Close() }()
		runtime.GC()
		base := liveHeap()
		mw := &heapWriter{w: f, base: base}
		bw := bufio.NewWriterSize(mw, 64<<10)
		if err := write(bw); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if err := bw.Flush(); err != nil {
			t.Fatal(err)
		}
		t.Logf("%s: %d bytes, %d writes, live heap at most %.1f MiB above the %.1f MiB before",
			name, mw.n, mw.writes, float64(mw.peak)/(1<<20), float64(base)/(1<<20))
		if mw.peak > largeHeapCeiling {
			t.Errorf("%s: the live heap grew by %d bytes, more than %d", name, mw.peak, largeHeapCeiling)
		}
		out, err := os.ReadFile(f.Name())
		if err != nil {
			t.Fatal(err)
		}
		return out
	}

	csv := measure("csv", func(w io.Writer) error { return g.WriteReport(ctx, w, rp, ReportFilter{}) })
	if n, want := bytes.Count(csv, []byte("\n")), 1+largeArtifacts+withFindings; n != want {
		t.Errorf("csv: %d lines, want %d", n, want)
	}

	var bom struct {
		Components []struct {
			Ref string `json:"bom-ref"`
		}
		Vulnerabilities []struct {
			ID      string
			Affects []struct{ Ref string }
		}
	}
	if err := json.Unmarshal(measure("cyclonedx", func(w io.Writer) error { return g.WriteSBOM(ctx, w, rp, CycloneDX, ReportFilter{}) }), &bom); err != nil {
		t.Fatalf("cyclonedx: %v", err)
	}
	if len(bom.Components) != largeArtifacts || bom.Components[largeArtifacts-1].Ref != "pkg:npm/pkg-120000@1.0.0" {
		t.Errorf("cyclonedx: %d components", len(bom.Components))
	}
	affects := 0
	for _, v := range bom.Vulnerabilities {
		affects += len(v.Affects)
		for i := 1; i < len(v.Affects); i++ {
			if v.Affects[i-1].Ref >= v.Affects[i].Ref {
				t.Fatalf("cyclonedx: %s affects %s after %s", v.ID, v.Affects[i].Ref, v.Affects[i-1].Ref)
			}
		}
	}
	if len(bom.Vulnerabilities) != 80 || affects != 2*withFindings || bom.Vulnerabilities[0].ID != "CVE-2025-1" ||
		bom.Vulnerabilities[0].Affects[0].Ref != "pkg:npm/pkg-000001@1.0.0" {
		t.Errorf("cyclonedx: %d vulnerabilities affecting %d components, want 80 and %d", len(bom.Vulnerabilities), affects, 2*withFindings)
	}

	var spdx struct {
		Packages      []struct{ SPDXID string }
		Relationships []struct{ RelatedSpdxElement string }
	}
	if err := json.Unmarshal(measure("spdx", func(w io.Writer) error { return g.WriteSBOM(ctx, w, rp, SPDX, ReportFilter{}) }), &spdx); err != nil {
		t.Fatalf("spdx: %v", err)
	}
	if len(spdx.Packages) != largeArtifacts || len(spdx.Relationships) != largeArtifacts ||
		spdx.Relationships[largeArtifacts-1].RelatedSpdxElement != spdx.Packages[largeArtifacts-1].SPDXID {
		t.Errorf("spdx: %d packages, %d relationships", len(spdx.Packages), len(spdx.Relationships))
	}
}

// heapWriter records the most the live heap grew above base, as of each write.
type heapWriter struct {
	w             io.Writer
	base, peak, n uint64
	writes        int
}

func (h *heapWriter) Write(p []byte) (int, error) {
	if live := liveHeap(); live > h.base && live-h.base > h.peak {
		h.peak = live - h.base
	}
	h.writes++
	h.n += uint64(len(p))
	return h.w.Write(p)
}

// liveHeap is the heap the last garbage collection found live.
func liveHeap() uint64 {
	s := []metrics.Sample{{Name: "/gc/heap/live:bytes"}}
	metrics.Read(s)
	return s[0].Value.Uint64()
}
