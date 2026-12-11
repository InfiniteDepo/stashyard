// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestPlanCleanup(t *testing.T) {
	now := time.Date(2026, 6, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.Add(-60*24*time.Hour), now.Add(-24*time.Hour)
	var items []cleanup.Item
	add := func(path, digest string, size int64, at time.Time, meta any) *cleanup.Item {
		it := cleanup.Item{ID: int64(len(items) + 1), Path: path, Digest: digest, Size: size, Updated: at}
		if meta != nil {
			it.Meta, _ = json.Marshal(meta)
		}
		items = append(items, it)
		return &items[len(items)-1]
	}
	d := func(s string) string { return "sha256:" + strings.Repeat(s, 64/len(s)) }
	blobAt := func(image, s string, size int64, at time.Time) { add(image+"/_blobs/"+d(s), d(s), size, at, nil) }
	man := func(image, s string, at time.Time, m manifestMeta) {
		add(image+"/_manifests/"+d(s), d(s), 1, at, m)
	}
	tag := func(image, name, s string, at time.Time) {
		add(image+"/_tags/"+name, d(s), 1, at, tagMeta{Digest: d(s)})
	}

	// app: v1 and v2 share layer 1; v1 has a signature (a referrer with its own blob).
	for _, b := range []string{"a1", "a2", "a3", "c1", "c2", "5b"} {
		blobAt("app", b, 100, old)
	}
	man("app", "01", old, manifestMeta{Blobs: []string{d("c1"), d("a1"), d("a2")}})
	man("app", "02", recent, manifestMeta{Blobs: []string{d("c2"), d("a1"), d("a3")}})
	man("app", "51", old, manifestMeta{Subject: d("01"), Blobs: []string{d("5b")}})
	tag("app", "v1", "01", old)
	tag("app", "v2", "02", recent)
	// Two untagged manifests pushed by digest: the newer is protected as the newest of its folder.
	man("app", "u1", old.Add(-time.Hour), manifestMeta{Blobs: []string{d("a1")}})
	man("app", "u2", old, manifestMeta{Blobs: []string{d("a1")}})
	// Orphan layers: an old one goes, a recent one (a push in progress) stays.
	blobAt("app", "0f", 7, old)
	blobAt("app", "0e", 7, now.Add(-time.Hour))

	// multi: an old tag on an index whose children go with it; the new tag is kept.
	for _, b := range []string{"ba", "bb", "bc"} {
		blobAt("multi", b, 10, old)
	}
	man("multi", "ma", old, manifestMeta{Blobs: []string{d("ba")}})
	man("multi", "mb", old, manifestMeta{Blobs: []string{d("bb")}})
	man("multi", "1d", old, manifestMeta{Manifests: []string{d("ma"), d("mb")}})
	man("multi", "mc", recent, manifestMeta{Blobs: []string{d("bc")}})
	tag("multi", "old", "1d", old)
	tag("multi", "new", "mc", recent)

	// keep/base: kept forever by a keep rule, however old.
	blobAt("keep/base", "kb", 10, old)
	man("keep/base", "k1", old, manifestMeta{Blobs: []string{d("kb")}})
	tag("keep/base", "k", "k1", old)
	tag("keep/base", "k-old", "k1", old.Add(-time.Hour))

	// A legal hold on v1's config keeps it while the rest of v1 goes.
	for i := range items {
		if items[i].Path == "app/_blobs/"+d("c1") {
			items[i].Hold = true
		}
	}

	policy := &repo.CleanupPolicy{Rules: []repo.CleanupRule{
		{Paths: []string{"keep/**"}, Action: repo.CleanupKeep},
		{Name: "old", Paths: []string{"**"}, Action: repo.CleanupDelete, OlderThan: repo.Period(30 * 24 * time.Hour)},
	}}
	plan := planCleanup(policy, items, nil, now)
	var got []string
	for _, c := range plan.Delete {
		got = append(got, c.Path)
		if c.Rule != "old" {
			t.Errorf("%s: rule %q", c.Path, c.Rule)
		}
	}
	want := []string{
		"app/_blobs/" + d("0f"),
		"app/_blobs/" + d("5b"),
		"app/_blobs/" + d("a2"),
		"app/_manifests/" + d("01"),
		"app/_manifests/" + d("51"),
		"app/_manifests/" + d("u1"),
		"app/_tags/v1",
		"multi/_blobs/" + d("ba"),
		"multi/_blobs/" + d("bb"),
		"multi/_manifests/" + d("1d"),
		"multi/_manifests/" + d("ma"),
		"multi/_manifests/" + d("mb"),
		"multi/_tags/old",
	}
	slices.Sort(want)
	if !slices.Equal(got, want) {
		t.Fatalf("deletes:\n got %v\nwant %v", got, want)
	}
	if plan.Scanned != len(items) || plan.Artifacts != len(want) {
		t.Errorf("scanned %d artifacts %d", plan.Scanned, plan.Artifacts)
	}
	if plan.Protected[cleanup.ProtectNewest] == 0 {
		t.Errorf("protected %v: the newest tag of each image and the newest untagged manifest stay", plan.Protected)
	}
	if plan.KeptForever != 2 {
		t.Errorf("kept forever %d, want the two keep/base tags", plan.KeptForever)
	}
	var bytes int64
	for _, c := range plan.Delete {
		bytes += c.Size
		if c.Path == "app/_tags/v1" && !strings.Contains(c.Reason, "frees 4 manifests and blobs (202 bytes)") {
			t.Errorf("v1 reason %q", c.Reason)
		}
	}
	if plan.Bytes != bytes {
		t.Errorf("bytes %d, want %d", plan.Bytes, bytes)
	}

	// Each delete waits for the deletes that reference it: tags, then manifests top-down, then blobs.
	pathOf := map[int64]string{}
	for _, c := range plan.Delete {
		pathOf[c.ID] = c.Path
	}
	deps := map[string][]string{}
	for _, c := range plan.Delete {
		for _, id := range c.DependsOn {
			deps[c.Path] = append(deps[c.Path], pathOf[id])
		}
		slices.Sort(deps[c.Path])
	}
	for path, want := range map[string][]string{
		"multi/_tags/old":             nil,
		"multi/_manifests/" + d("1d"): {"multi/_tags/old"},
		"multi/_manifests/" + d("ma"): {"multi/_manifests/" + d("1d")},
		"multi/_blobs/" + d("ba"):     {"multi/_manifests/" + d("ma")},
		"app/_manifests/" + d("01"):   {"app/_manifests/" + d("51"), "app/_tags/v1"},
		"app/_blobs/" + d("a2"):       {"app/_manifests/" + d("01")},
		"app/_blobs/" + d("0f"):       nil,
	} {
		if !slices.Equal(deps[path], want) {
			t.Errorf("%s depends on %v, want %v", path, deps[path], want)
		}
	}

	// Deleting the subject's last tag by name keeps a referrer that is itself tagged, and with it the subject.
	items = append(items, cleanup.Item{ID: 1000, Path: "app/_tags/sig", Digest: d("51"), Size: 1, Updated: recent,
		Meta: json.RawMessage(`{"digest":"` + d("51") + `"}`)})
	plan = planCleanup(policy, items, nil, now)
	for _, c := range plan.Delete {
		if strings.Contains(c.Path, d("01")) || strings.Contains(c.Path, d("a2")) || strings.Contains(c.Path, d("51")) {
			t.Errorf("%s deleted though a kept referrer points at its manifest", c.Path)
		}
	}

	// Without rules nothing goes, orphans included.
	if plan := planCleanup(&repo.CleanupPolicy{}, items, nil, now); len(plan.Delete) != 0 {
		t.Errorf("default keep deleted %v", plan.Delete)
	}
}

func TestSplitStored(t *testing.T) {
	for _, tc := range []struct{ in, image, dir, name string }{
		{"a/b/_tags/v1", "a/b", dirTags, "v1"},
		{"a/b/_tags/_prod", "a/b", dirTags, "_prod"},
		{"a/_manifests/sha256:x", "a", dirManifests, "sha256:x"},
		{"a/_blobs/sha256:x", "a", dirBlobs, "sha256:x"},
		{"a/_other/x", "", "", ""},
		{"_tags/x", "", "", ""},
		{"a/_tags/", "", "", ""},
	} {
		image, dir, name, ok := splitStored(tc.in)
		if ok != (tc.image != "") || image != tc.image || dir != tc.dir || name != tc.name {
			t.Errorf("%s: %q %q %q %v", tc.in, image, dir, name, ok)
		}
	}
}
