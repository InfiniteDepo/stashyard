// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"slices"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// TestPlanCleanupKeepsVersionsWhole checks that a version's .info, .mod and .zip go together, and only with the .zip.
func TestPlanCleanupKeepsVersionsWhole(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.AddDate(0, -3, 0), now.AddDate(0, 0, -1)
	var items []cleanup.Item
	add := func(p string, used time.Time, hold bool) {
		items = append(items, cleanup.Item{ID: int64(len(items) + 1), Path: p, Size: 10, Updated: old, LastDownloaded: &used, Hold: hold})
	}
	add("m/@v/v1.0.0.info", recent, false) // the .zip is unused: the version goes, .info and .mod with it
	add("m/@v/v1.0.0.mod", recent, false)
	add("m/@v/v1.0.0.zip", old, false)
	add("m/@v/v2.0.0.info", old, false) // the .zip is in use: the version stays whole
	add("m/@v/v2.0.0.mod", old, false)
	add("m/@v/v2.0.0.zip", recent, false)
	add("m/@v/v3.0.0.info", old, false) // a held .mod keeps the version
	add("m/@v/v3.0.0.mod", old, true)
	add("m/@v/v3.0.0.zip", old, false)
	add("m/@v/v4.0.0.info", old, false) // leftovers without a .zip go
	add("m/@v/list", old, false)
	p := &repo.CleanupPolicy{Rules: []repo.CleanupRule{{Name: "unused", Paths: []string{"**"}, Action: repo.CleanupDelete,
		NotDownloadedFor: repo.Period(30 * 24 * time.Hour), AllowDeleteLatest: true}}}
	plan := planCleanup(p, items, map[int64]string{11: "registryMetadata"}, now)
	var got []string
	deps := map[string][]int64{}
	for _, c := range plan.Delete {
		got = append(got, c.Path)
		deps[c.Path] = c.DependsOn
	}
	want := []string{"m/@v/v1.0.0.info", "m/@v/v1.0.0.mod", "m/@v/v1.0.0.zip", "m/@v/v4.0.0.info"}
	if !slices.Equal(got, want) {
		t.Fatalf("delete = %v, want %v", got, want)
	}
	if !slices.Equal(deps["m/@v/v1.0.0.info"], []int64{3}) || !slices.Equal(deps["m/@v/v1.0.0.mod"], []int64{3}) {
		t.Errorf(".info and .mod must be deleted after the .zip: %v", deps)
	}
	if plan.Artifacts != 4 || plan.Bytes != 40 || plan.Rules[0].Artifacts != 4 {
		t.Errorf("counts: %d artifacts, %d bytes, rule %+v", plan.Artifacts, plan.Bytes, plan.Rules[0])
	}
	if plan.Protected[cleanup.ProtectVersionUnit] != 2 || plan.Protected[cleanup.ProtectLegalHold] < 1 {
		t.Errorf("protected = %v", plan.Protected)
	}
}
