// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"slices"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestPlanCleanup(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	var id int64
	var items []cleanup.Item
	add := func(p string, daysAgo int) {
		id++
		items = append(items, cleanup.Item{ID: id, Path: p, Size: 10, Updated: now.AddDate(0, 0, -daysAgo)})
	}
	// zlib/1.0@corp/stable: one revision; zlib/2.0: an old revision with a package, and a newer one.
	add("zlib/1.0/corp/stable/r1/export/conan_export.tgz", 30)
	add("zlib/1.0/corp/stable/r1/export/conanmanifest.txt", 30)
	add("zlib/2.0/_/_/old/export/conan_export.tgz", 20)
	add("zlib/2.0/_/_/old/export/conanmanifest.txt", 20)
	add("zlib/2.0/_/_/old/package/p1/pr1/conan_package.tgz", 20)
	add("zlib/2.0/_/_/old/package/p1/pr1/conanmanifest.txt", 20)
	add("zlib/2.0/_/_/new/export/conan_export.tgz", 10)
	add("zlib/2.0/_/_/new/export/conanmanifest.txt", 10)
	add("zlib/2.0/_/_/new/package/p1/pr1/conan_package.tgz", 10)
	add("zlib/2.0/_/_/new/package/p1/pr1/conanmanifest.txt", 10)
	add("zlib/2.0/_/_/new/package/p1/pr2/conan_package.tgz", 5)
	add("zlib/2.0/_/_/new/package/p1/pr2/conanmanifest.txt", 5)
	add("zlib/1.5/_/_/r0/export/conanmanifest.txt", 40)

	deleted := func(p *cleanup.Plan) []string {
		var out []string
		for _, c := range p.Delete {
			out = append(out, c.Path)
		}
		slices.Sort(out)
		return out
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	got := deleted(planCleanup(keep1, items, nil, now))
	want := []string{
		// zlib/1.5@_/_ is older than 2.0 in the same name, user and channel; zlib/1.0@corp/stable is not.
		"zlib/1.5/_/_/r0/export/conanmanifest.txt",
		// zlib/2.0's older recipe revision goes whole, with its package.
		"zlib/2.0/_/_/old/export/conan_export.tgz",
		"zlib/2.0/_/_/old/export/conanmanifest.txt",
		"zlib/2.0/_/_/old/package/p1/pr1/conan_package.tgz",
		"zlib/2.0/_/_/old/package/p1/pr1/conanmanifest.txt",
		// The newest recipe revision's older package revision goes whole.
		"zlib/2.0/_/_/new/package/p1/pr1/conan_package.tgz",
		"zlib/2.0/_/_/new/package/p1/pr1/conanmanifest.txt",
	}
	if slices.Sort(want); !slices.Equal(got, want) {
		t.Errorf("keep 1 deleted\n%q\nwant\n%q", got, want)
	}

	// A rule that selects a payload but not its manifest deletes nothing: the revision stays whole.
	payloads := &repo.CleanupPolicy{Rules: []repo.CleanupRule{{Paths: []string{"**/conan_export.tgz"}, Action: repo.CleanupDelete, OlderThan: repo.Period(24 * time.Hour), AllowDeleteLatest: true}}}
	p := planCleanup(payloads, items, nil, now)
	if got := deleted(p); len(got) != 0 {
		t.Errorf("payload rule deleted %q", got)
	}
	if p.Protected[cleanup.ProtectVersionUnit] == 0 {
		t.Errorf("protected = %v", p.Protected)
	}

	// A legal hold on any file keeps its revision.
	items[2].Hold = true
	if got := deleted(planCleanup(keep1, items, nil, now)); slices.Contains(got, "zlib/2.0/_/_/old/export/conanmanifest.txt") {
		t.Errorf("a held revision was deleted: %q", got)
	}
}
