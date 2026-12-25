// SPDX-License-Identifier: Apache-2.0

package cleanup

import (
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/repo"
)

var now = time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)

func ago(days int) time.Time { return now.Add(-time.Duration(days) * 24 * time.Hour) }

func item(id int64, path string, uploaded int, purl string) Item {
	return Item{ID: id, Path: path, Digest: "sha256:x", Size: 100, Updated: ago(uploaded), PURL: purl}
}

func deleted(p *Plan) []string {
	var out []string
	for _, c := range p.Delete {
		out = append(out, c.Path)
	}
	return out
}

func check(t *testing.T, name string, p *Plan, want ...string) {
	t.Helper()
	got := deleted(p)
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Errorf("%s: deleted %v, want %v", name, got, want)
	}
}

func TestSnapshotsOlderThan30DaysReleasesKeptForever(t *testing.T) {
	pol := &repo.CleanupPolicy{Rules: []repo.CleanupRule{
		{Paths: []string{"releases/**"}, Action: repo.CleanupKeep},
		{Name: "old snapshots", Paths: []string{"snapshots/**"}, Action: repo.CleanupDelete, OlderThan: repo.Period(30 * 24 * time.Hour)},
	}}
	items := []Item{
		item(1, "snapshots/app-1.tgz", 40, ""), item(2, "snapshots/app-2.tgz", 10, ""),
		item(3, "releases/app-1.0.tgz", 400, ""), item(4, "other/x", 400, ""),
	}
	p := Compute(pol, items, nil, now)
	check(t, "snapshots", p, "snapshots/app-1.tgz")
	if p.KeptForever != 1 || p.Delete[0].Rule != "old snapshots" || p.Delete[0].Reason != "uploaded 40d ago" {
		t.Errorf("plan = %+v %+v", p, p.Delete)
	}
	if p.Rules[2].Rule != "default" || p.Rules[2].Matched != 1 {
		t.Errorf("rules = %+v", p.Rules)
	}
}

func TestFirstMatchingRuleWins(t *testing.T) {
	pol := &repo.CleanupPolicy{Rules: []repo.CleanupRule{
		{Paths: []string{"a/keep/**"}, Action: repo.CleanupKeep},
		{Paths: []string{"a/**"}, Action: repo.CleanupDelete, OlderThan: repo.Period(time.Hour)},
	}, Default: &repo.CleanupRule{Action: repo.CleanupDelete, OlderThan: repo.Period(100 * 24 * time.Hour)}}
	items := []Item{item(1, "a/keep/x", 50, ""), item(2, "a/y", 50, ""), item(3, "b/old", 200, ""), item(4, "b/new", 50, ""),
		item(5, "a/z", 1, "")} // a/z and b/new are the newest files of their folders, so they stay
	check(t, "first match", Compute(pol, items, nil, now), "a/y", "b/old")
}

func TestNotDownloadedFor(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, NotDownloadedFor: repo.Period(90 * 24 * time.Hour)}}
	recent, old := ago(5), ago(120)
	a, b, c := item(1, "a", 200, ""), item(2, "b", 200, ""), item(3, "c", 10, "")
	a.LastDownloaded, b.LastDownloaded = &recent, &old
	d := item(4, "d", 200, "") // never downloaded, uploaded long ago
	check(t, "idle", Compute(pol, []Item{a, b, c, d}, nil, now), "b", "d")
}

func TestKeepLatestAndNewestProtection(t *testing.T) {
	var items []Item
	for i, v := range []string{"1.0.0", "1.1.0", "1.10.0", "1.2.0", "2.0.0-beta.1"} {
		// Upload order deliberately differs from version order.
		items = append(items, item(int64(i+1), "lib/"+v+"/lib.tgz", 10*(i+1), "pkg:npm/lib@"+v))
	}
	keep2 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 2}}
	// Newest by version: 2.0.0-beta.1, 1.10.0, then 1.2.0, 1.1.0, 1.0.0.
	check(t, "keep 2", Compute(keep2, items, nil, now), "lib/1.0.0/lib.tgz", "lib/1.1.0/lib.tgz", "lib/1.2.0/lib.tgz")

	// Pre-releases only: the single beta is the newest version, so it is protected unless allowed.
	pre := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, PrereleaseOnly: true, OlderThan: repo.Period(time.Hour)}}
	p := Compute(pre, items, nil, now)
	check(t, "pre-release newest protected", p)
	if p.Protected[ProtectNewest] != 1 {
		t.Errorf("protected = %v", p.Protected)
	}
	pre.Default.AllowDeleteLatest = true
	check(t, "pre-release allowed", Compute(pre, items, nil, now), "lib/2.0.0-beta.1/lib.tgz")

	// Age alone never deletes the newest version of a package.
	old := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, OlderThan: repo.Period(time.Hour)}}
	check(t, "newest kept", Compute(old, items, nil, now),
		"lib/1.0.0/lib.tgz", "lib/1.1.0/lib.tgz", "lib/1.10.0/lib.tgz", "lib/1.2.0/lib.tgz")
}

func TestKeepLatestWithoutPackageCoordinatesCountsFilesPerFolder(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	items := []Item{item(1, "builds/a.zip", 3, ""), item(2, "builds/b.zip", 1, ""), item(3, "other/c.zip", 9, "")}
	check(t, "per folder", Compute(pol, items, nil, now), "builds/a.zip")
}

func TestNewestFileOfAFolderIsProtected(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, OlderThan: repo.Period(time.Hour)}}
	items := []Item{item(1, "builds/1.zip", 30, ""), item(2, "builds/2.zip", 20, ""), item(3, "builds/3.zip", 10, "")}
	p := Compute(pol, items, nil, now)
	check(t, "folder newest", p, "builds/1.zip", "builds/2.zip")
	if p.Protected[ProtectNewest] != 1 {
		t.Errorf("protected = %v", p.Protected)
	}
	pol.Default.AllowDeleteLatest = true
	check(t, "folder newest allowed", Compute(pol, items, nil, now), "builds/1.zip", "builds/2.zip", "builds/3.zip")
}

func TestMaxSizeDeletesLeastRecentlyUsed(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, MaxSize: 250}}
	used := ago(1)
	a, b, c := item(1, "a", 30, ""), item(2, "b", 20, ""), item(3, "c", 10, "")
	a.LastDownloaded = &used // recently used, so b goes first, then c
	p := Compute(pol, []Item{a, b, c}, nil, now)
	check(t, "max size", p, "b")
	pol.Default.MaxSize = 100
	// c is the newest file of the folder, so a goes instead.
	check(t, "max size 100", Compute(pol, []Item{a, b, c}, nil, now), "a", "b")
}

func TestProtections(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, OlderThan: repo.Period(time.Hour)}}
	held, layer, free := item(1, "held", 9, ""), item(2, "layer", 9, ""), item(3, "free", 9, "")
	held.Hold = true
	p := Compute(pol, []Item{held, layer, free}, map[int64]string{2: "referenced by a kept image"}, now)
	check(t, "protections", p, "free")
	if p.Protected[ProtectLegalHold] != 1 || p.Protected["referenced by a kept image"] != 1 {
		t.Errorf("protected = %v", p.Protected)
	}
	if p := Compute(nil, []Item{free}, nil, now); len(p.Delete) != 0 {
		t.Error("no policy deleted something")
	}
}

func TestVersionsThatDoNotParseSortAfterThoseThatDo(t *testing.T) {
	pol := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	items := []Item{item(1, "a", 5, "pkg:npm/x@not-a-version"), item(2, "b", 1, "pkg:npm/x@1.0.0")}
	check(t, "unparseable", Compute(pol, items, nil, now), "a")
	// The newest version was uploaded first and an odd version string last: 2.0.0 is still the one kept.
	items = []Item{item(1, "a", 1, "pkg:npm/x@not-a-version"), item(2, "b", 5, "pkg:npm/x@1.0.0"),
		item(3, "c", 10, "pkg:npm/x@2.0.0")}
	check(t, "newest version kept", Compute(pol, items, nil, now), "a", "b")
	// Package types the gate does not know still group by package URL.
	items = []Item{item(1, "a", 5, "pkg:generic/tool@1"), item(2, "b", 1, "pkg:generic/tool@2")}
	check(t, "generic purl", Compute(pol, items, nil, now), "a")
}

func TestPolicyValidation(t *testing.T) {
	bad := []repo.CleanupPolicy{
		{Rules: []repo.CleanupRule{{Paths: []string{"x/**"}, Action: repo.CleanupDelete}}},                          // no criteria
		{Rules: []repo.CleanupRule{{Action: repo.CleanupKeep}}},                                                     // no paths
		{Rules: []repo.CleanupRule{{Paths: []string{"x"}, Action: repo.CleanupKeep, KeepLatest: 2}}},                // keep with criteria
		{Rules: []repo.CleanupRule{{Paths: []string{"x"}, Action: "archive", OlderThan: 1}}},                        // action
		{Default: &repo.CleanupRule{Paths: []string{"x"}, Action: repo.CleanupKeep}},                                // default paths
		{Schedule: &repo.CleanupSchedule{At: "25:00"}},                                                              // clock
		{Schedule: &repo.CleanupSchedule{Every: repo.Period(time.Minute)}},                                          // too often
		{Rules: []repo.CleanupRule{{Paths: []string{"/abs"}, Action: repo.CleanupKeep}}},                            // absolute
		{Rules: []repo.CleanupRule{{Paths: []string{"x"}, Action: repo.CleanupDelete, OlderThan: repo.Period(-1)}}}, // negative
		{Rules: []repo.CleanupRule{{Paths: []string{"releases/**.jar"}, Action: repo.CleanupKeep}}},                 // ** not a segment
	}
	for i, p := range bad {
		if err := p.Validate(); err == nil {
			t.Errorf("case %d accepted", i)
		}
	}
}

func TestScheduleNext(t *testing.T) {
	at := time.Date(2026, 12, 1, 1, 0, 0, 0, time.UTC)
	if got := (*repo.CleanupSchedule)(nil).Next(at); !got.Equal(time.Date(2026, 12, 1, 2, 0, 0, 0, time.UTC)) {
		t.Errorf("default next = %v", got)
	}
	s := &repo.CleanupSchedule{At: "00:30", Every: repo.Period(6 * time.Hour)}
	if got := s.Next(at); !got.Equal(time.Date(2026, 12, 1, 6, 30, 0, 0, time.UTC)) {
		t.Errorf("6h next = %v", got)
	}
	if got := s.Next(time.Date(2026, 12, 1, 6, 30, 0, 0, time.UTC)); !got.Equal(time.Date(2026, 12, 1, 12, 30, 0, 0, time.UTC)) {
		t.Errorf("next at a run time = %v", got)
	}
	if s.Spec() != "00:30/6h0m0s" || (*repo.CleanupSchedule)(nil).Spec() != "02:00/1d" {
		t.Errorf("spec = %s %s", s.Spec(), (*repo.CleanupSchedule)(nil).Spec())
	}
}

func TestDeps(t *testing.T) {
	planned := map[int64]bool{1: true, 2: true, 3: true}
	for _, tc := range []struct {
		name            string
		on              []int64
		gone, skipped   map[int64]bool
		waiting, blocks bool
	}{
		{"no references", nil, nil, nil, false, false},
		{"referrer pending", []int64{1}, nil, nil, true, false},
		{"referrer gone", []int64{1}, map[int64]bool{1: true}, nil, false, false},
		{"referrer skipped", []int64{1, 2}, map[int64]bool{1: true}, map[int64]bool{2: true}, false, true},
		{"referrer not planned", []int64{9}, nil, nil, false, false},
	} {
		waiting, blocked := deps(Candidate{DependsOn: tc.on}, planned, tc.gone, tc.skipped)
		if waiting != tc.waiting || blocked != tc.blocks {
			t.Errorf("%s: waiting %v blocked %v", tc.name, waiting, blocked)
		}
	}
}

func TestDebVersionsWithoutDistroOrderByDebianVersion(t *testing.T) {
	var items []Item
	// Uploaded newest-version-first, so upload time would keep the wrong ones.
	for i, v := range []string{"2:0.9-1", "1.10-1", "1.9-1", "1.10~rc1-1"} {
		items = append(items, item(int64(i+1), "pool/main/h/hello/"+v+".deb", i+1, "pkg:deb/debian/hello@"+v+"?arch=amd64"))
	}
	keep2 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 2}}
	// Newest by Debian version: 2:0.9-1 (epoch), 1.10-1, then 1.10~rc1-1, 1.9-1.
	check(t, "keep 2", Compute(keep2, items, nil, now), "pool/main/h/hello/1.10~rc1-1.deb", "pool/main/h/hello/1.9-1.deb")
}

// TestDistroVersionsKeptPerFolderAndArch keeps the newest versions in each branch and architecture: newer
// versions in one never make another's only copy a deletion candidate.
func TestDistroVersionsKeptPerFolderAndArch(t *testing.T) {
	items := []Item{
		item(1, "v3.19/main/x86_64/hello-1.0-r0.apk", 1, "pkg:apk/alpine/hello@1.0-r0?arch=x86_64"),
		item(2, "v3.20/main/x86_64/hello-1.1-r0.apk", 2, "pkg:apk/alpine/hello@1.1-r0?arch=x86_64"),
		item(3, "v3.20/main/x86_64/hello-1.2-r0.apk", 3, "pkg:apk/alpine/hello@1.2-r0?arch=x86_64"),
		item(4, "v3.20/main/aarch64/hello-1.0-r0.apk", 4, "pkg:apk/alpine/hello@1.0-r0?arch=aarch64"),
		item(5, "pool/main/h/hello/hello_1.0_amd64.deb", 5, "pkg:deb/debian/hello@1.0?arch=amd64"),
		item(6, "pool/main/h/hello/hello_1.1_amd64.deb", 6, "pkg:deb/debian/hello@1.1?arch=amd64"),
		item(7, "pool/main/h/hello/hello_1.0_arm64.deb", 7, "pkg:deb/debian/hello@1.0?arch=arm64"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "v3.20/main/x86_64/hello-1.1-r0.apk", "pool/main/h/hello/hello_1.0_amd64.deb")
}

// TestRpmEpochOrders checks that an RPM's epoch qualifier orders before its version.
func TestRpmEpochOrders(t *testing.T) {
	items := []Item{
		item(1, "el9/tool-2.0-1.x86_64.rpm", 1, "pkg:rpm/tool@2.0-1?arch=x86_64"),
		item(2, "el9/tool-1.0-1.x86_64.rpm", 2, "pkg:rpm/tool@1.0-1?arch=x86_64&epoch=1"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "el9/tool-2.0-1.x86_64.rpm")
}

// TestTerraformVersionsOrderPerFolder checks that Terraform modules and providers order by semver within their
// folder: a module for another system, or a provider from another registry, keeps its own newest version.
func TestTerraformVersionsOrderPerFolder(t *testing.T) {
	items := []Item{
		item(1, "modules/acme/app/aws/1.10.0.tar.gz", 1, "pkg:terraform/acme/app@1.10.0?system=aws"),
		item(2, "modules/acme/app/aws/1.9.0.tar.gz", 2, "pkg:terraform/acme/app@1.9.0?system=aws"),
		item(3, "modules/acme/app/azurerm/1.0.0.tar.gz", 3, "pkg:terraform/acme/app@1.0.0?system=azurerm"),
		item(4, "providers/registry.example.org/acme/app/terraform-provider-app_1.0.0_linux_amd64.zip", 4,
			"pkg:terraform/acme/app@1.0.0?registry=registry.example.org&os=linux&arch=amd64"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "modules/acme/app/aws/1.9.0.tar.gz")
}

// TestTerraformProviderBuildsRankPerOS checks that a provider's builds for each operating system are ranked apart:
// keeping one version keeps the newest build for each, even where another system has newer versions.
func TestTerraformProviderBuildsRankPerOS(t *testing.T) {
	const dir = "providers/registry.example.org/acme/widget/"
	purl := func(v, os string) string {
		return "pkg:terraform/acme/widget@" + v + "?registry=registry.example.org&os=" + os + "&arch=amd64"
	}
	items := []Item{
		item(1, dir+"terraform-provider-widget_1.1.0_linux_amd64.zip", 3, purl("1.1.0", "linux")),
		item(2, dir+"terraform-provider-widget_1.0.0_linux_amd64.zip", 2, purl("1.0.0", "linux")),
		item(3, dir+"terraform-provider-widget_1.0.0_darwin_amd64.zip", 1, purl("1.0.0", "darwin")),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), dir+"terraform-provider-widget_1.0.0_linux_amd64.zip")
}

// TestCocoaPodsVersionsOrderByVersion checks that pods rank by version, across their per-version folders: keeping
// one version keeps 1.10.0 even though 1.9.0 was stored later, and each pod is ranked on its own.
func TestCocoaPodsVersionsOrderByVersion(t *testing.T) {
	items := []Item{
		item(1, "Lib/1.10.0/Lib-1.10.0.tar.gz", 1, "pkg:cocoapods/Lib@1.10.0"),
		item(2, "Lib/1.9.0/Lib-1.9.0.tar.gz", 2, "pkg:cocoapods/Lib@1.9.0"),
		item(3, "Other/0.1.0/Other-0.1.0.zip", 3, "pkg:cocoapods/Other@0.1.0"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "Lib/1.9.0/Lib-1.9.0.tar.gz")
}

// TestVagrantBoxVersionsKeptPerProviderAndArch checks that a box's versions rank by version across their
// per-version folders, per provider and architecture: keeping one version deletes virtualbox/amd64 1.9.0, but
// keeps the only libvirt and arm64 boxes, though 1.10.0 is newer.
func TestVagrantBoxVersionsKeptPerProviderAndArch(t *testing.T) {
	items := []Item{
		item(1, "corp/web/1.10.0/virtualbox/amd64.box", 1, "pkg:vagrant/corp/web@1.10.0"),
		item(2, "corp/web/1.9.0/virtualbox/amd64.box", 2, "pkg:vagrant/corp/web@1.9.0"),
		item(3, "corp/web/1.9.0/libvirt/amd64.box", 3, "pkg:vagrant/corp/web@1.9.0"),
		item(4, "corp/web/1.9.0/virtualbox/arm64.box", 4, "pkg:vagrant/corp/web@1.9.0"),
		item(5, "corp/db/0.1.0/virtualbox/amd64.box", 5, "pkg:vagrant/corp/db@0.1.0"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "corp/web/1.9.0/virtualbox/amd64.box")
}

func TestCRANVersionsKeptPerDirectory(t *testing.T) {
	items := []Item{
		item(1, "src/contrib/R6_2.6.1.tar.gz", 1, "pkg:cran/R6@2.6.1"),
		item(2, "src/contrib/R6_2.10.0.tar.gz", 2, "pkg:cran/R6@2.10.0"),
		item(3, "bin/windows/contrib/4.5/R6_2.6.1.zip", 3, "pkg:cran/R6@2.6.1"),
		item(4, "bin/windows/contrib/4.6/R6_2.10.0.zip", 4, "pkg:cran/R6@2.10.0"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "src/contrib/R6_2.6.1.tar.gz")
}

func TestSwiftVersionsKeptPerPackage(t *testing.T) {
	// Two packages whose uploaders name the same source repository: each keeps its own newest release.
	items := []Item{
		item(1, "mona/linkedlist/1.0.0.zip", 1, "pkg:swift/github.com/mona/linkedlist@1.0.0"),
		item(2, "mona/linkedlist/1.1.0.zip", 2, "pkg:swift/github.com/mona/linkedlist@1.1.0"),
		item(3, "other/copy/2.0.0.zip", 3, "pkg:swift/github.com/mona/linkedlist@2.0.0"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "mona/linkedlist/1.0.0.zip")
}

func TestHuggingFaceModelsAndDatasetsKeptApart(t *testing.T) {
	// A model and a dataset with the same ID: a newer dataset commit does not count against the model's head.
	a, b, c := strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)
	items := []Item{
		item(1, "models/acme/x/"+a+"/w.bin", 3, "pkg:huggingface/acme/x@"+a),
		item(2, "models/acme/x/"+b+"/w.bin", 2, "pkg:huggingface/acme/x@"+b),
		item(3, "datasets/acme/x/"+c+"/d.csv", 1, "pkg:huggingface/acme/x@"+c+"?repository_type=dataset"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "models/acme/x/"+a+"/w.bin")
}

func TestPuppetReleasesOrderBySemver(t *testing.T) {
	// 2.10.0 is newer than 2.9.0 though stored earlier, and a prerelease is older than its release; each module is
	// ranked on its own.
	items := []Item{
		item(1, "corp/tools/corp-tools-2.10.0.tar.gz", 3, "pkg:puppet/corp/tools@2.10.0"),
		item(2, "corp/tools/corp-tools-2.9.0.tar.gz", 1, "pkg:puppet/corp/tools@2.9.0"),
		item(3, "corp/tools/corp-tools-2.10.0-rc.1.tar.gz", 2, "pkg:puppet/corp/tools@2.10.0-rc.1"),
		item(4, "corp/other/corp-other-0.1.0.tar.gz", 4, "pkg:puppet/corp/other@0.1.0"),
	}
	keep2 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 2}}
	check(t, "keep 2", Compute(keep2, items, nil, now), "corp/tools/corp-tools-2.9.0.tar.gz")
}

func TestChefVersionsOrderBySemver(t *testing.T) {
	// 1.10.0 is newer than 1.9.0 though stored earlier; each cookbook is ranked on its own.
	items := []Item{
		item(1, "apt/apt-1.10.0.tgz", 3, "pkg:chef/apt@1.10.0"),
		item(2, "apt/apt-1.9.0.tgz", 1, "pkg:chef/apt@1.9.0"),
		item(3, "apt/apt-1.2.0.tgz", 2, "pkg:chef/apt@1.2.0"),
		item(4, "yum/yum-0.1.0.tgz", 4, "pkg:chef/yum@0.1.0"),
	}
	keep2 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 2}}
	check(t, "keep 2", Compute(keep2, items, nil, now), "apt/apt-1.2.0.tgz")
}

func TestBazelVersionsOrderAsBazelDoes(t *testing.T) {
	// 1.10.0 is newer than 1.9.0 though stored earlier, a pre-release is older than its release, and each module is
	// ranked on its own, whatever the folders its versions are in.
	items := []Item{
		item(1, "rules_x/1.10.0/rules_x-1.10.0.tar.gz", 3, "pkg:bazel/rules_x@1.10.0"),
		item(2, "rules_x/1.9.0/rules_x-1.9.0.tar.gz", 1, "pkg:bazel/rules_x@1.9.0"),
		item(3, "rules_x/1.10.0-rc1/rules_x-1.10.0-rc1.tar.gz", 2, "pkg:bazel/rules_x@1.10.0-rc1"),
		item(4, "rules_y/0.1.0/rules_y-0.1.0.tar.gz", 4, "pkg:bazel/rules_y@0.1.0"),
	}
	keep2 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 2}}
	check(t, "keep 2", Compute(keep2, items, nil, now), "rules_x/1.9.0/rules_x-1.9.0.tar.gz")
}

func TestAnsibleVersionsOrderBySemver(t *testing.T) {
	// 1.10.0 is newer than 1.9.0 though stored earlier; each collection is ranked on its own.
	items := []Item{
		item(1, "corp/tools/corp-tools-1.10.0.tar.gz", 2, "pkg:ansible/corp/tools@1.10.0"),
		item(2, "corp/tools/corp-tools-1.9.0.tar.gz", 1, "pkg:ansible/corp/tools@1.9.0"),
		item(3, "corp/other/corp-other-0.1.0.tar.gz", 3, "pkg:ansible/corp/other@0.1.0"),
	}
	keep1 := &repo.CleanupPolicy{Default: &repo.CleanupRule{Action: repo.CleanupDelete, KeepLatest: 1}}
	check(t, "keep 1", Compute(keep1, items, nil, now), "corp/tools/corp-tools-1.9.0.tar.gz")
}
