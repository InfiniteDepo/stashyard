// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"archive/zip"
	"bytes"
	"errors"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

func TestNormalizeVersion(t *testing.T) {
	for in, want := range map[string]string{"1.0": "1.0.0", "1": "1.0.0", "1.0.0.0": "1.0.0", "1.2.3.4": "1.2.3.4",
		"01.02.03": "1.2.3", "1.0.0-Beta.1": "1.0.0-Beta.1", "1.0.0+abc": "1.0.0", "2.0-rc+build.5": "2.0.0-rc"} {
		if got, ok := normalizeVersion(in); !ok || got != want {
			t.Errorf("normalizeVersion(%q) = %q, %v; want %q", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "v1.0", "1.0.0.0.0", "1..0", "1.0-", "1.0-beta..1", "abc", "99999999999.0"} {
		if got, ok := normalizeVersion(in); ok {
			t.Errorf("normalizeVersion(%q) = %q, want invalid", in, got)
		}
	}
}

func TestCompareVersions(t *testing.T) {
	want := []string{"1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0-beta.2", "1.0.0-beta.11", "1.0.0-RC.1",
		"1.0.0", "1.0.0.1", "1.2.0", "1.10.0", "2.0.0"}
	got := slices.Clone(want)
	slices.Reverse(got)
	slices.SortStableFunc(got, compareVersions)
	if !slices.Equal(got, want) {
		t.Errorf("sorted = %v", got)
	}
}

func TestReadNupkg(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create("lib/net8.0/Nested.nuspec") // not at the root: ignored
	_, _ = f.Write([]byte("<package/>"))
	f, _ = zw.Create("Example.Lib.nuspec")
	_, _ = f.Write([]byte(`<?xml version="1.0"?><package xmlns="http://schemas.microsoft.com/packaging/2010/07/nuspec.xsd">
<metadata><id>Example.Lib</id><version>1.0</version><license type="expression">MIT</license>
<dependencies><dependency id="Dep.One" version="1.2"/><group targetFramework="net8.0"><dependency id="Dep.Two" version="[2.0,3.0)"/></group></dependencies>
</metadata></package>`))
	_ = zw.Close()
	m, nuspec, err := readNupkg(bytes.NewReader(buf.Bytes()), int64(buf.Len()))
	if err != nil {
		t.Fatal(err)
	}
	if m.ID != "Example.Lib" || m.Version != "1.0.0" || m.License != "MIT" || len(nuspec) == 0 || len(m.DependencyGroups) != 2 ||
		m.DependencyGroups[0].TargetFramework != "net8.0" || m.DependencyGroups[1].Dependencies[0].ID != "Dep.One" {
		t.Errorf("manifest = %+v", m)
	}
	if _, _, err := readNupkg(bytes.NewReader([]byte("nope")), 4); err == nil {
		t.Error("a non-zip was accepted")
	}
}

// TestReadNupkgEntryCap checks that a package's entries are counted before its central directory is loaded.
func TestReadNupkgEntryCap(t *testing.T) {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for i := range unpack.MaxEntries + 1 {
		if _, err := zw.CreateHeader(&zip.FileHeader{Name: strconv.Itoa(i), Method: zip.Store}); err != nil {
			t.Fatal(err)
		}
	}
	_ = zw.Close()
	if _, _, err := readNupkg(bytes.NewReader(buf.Bytes()), int64(buf.Len())); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("too many entries: %v", err)
	}
}

// TestPlanCleanupKeepsVersionsWhole checks that a version's .nuspec goes with its .nupkg, and only with it.
func TestPlanCleanupKeepsVersionsWhole(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	old, recent := now.AddDate(0, -3, 0), now.AddDate(0, 0, -1)
	var items []cleanup.Item
	add := func(p string, used time.Time, hold bool) {
		items = append(items, cleanup.Item{ID: int64(len(items) + 1), Path: p, Size: 10, Updated: old, LastDownloaded: &used, Hold: hold})
	}
	add("lib/1.0.0/lib.1.0.0.nupkg", old, false) // unused: goes, with its .nuspec
	add("lib/1.0.0/lib.nuspec", recent, false)
	add("lib/2.0.0/lib.2.0.0.nupkg", recent, false) // in use: the .nuspec stays
	add("lib/2.0.0/lib.nuspec", old, false)
	add("lib/3.0.0/lib.3.0.0.nupkg", old, false) // a held .nuspec keeps the version
	add("lib/3.0.0/lib.nuspec", old, true)
	add("lib/_nuget/index.json", old, false)
	p := &repo.CleanupPolicy{Rules: []repo.CleanupRule{{Paths: []string{"**"}, Action: repo.CleanupDelete,
		NotDownloadedFor: repo.Period(30 * 24 * time.Hour), AllowDeleteLatest: true}}}
	plan := planCleanup(p, items, map[int64]string{7: "registryMetadata"}, now)
	var got []string
	for _, c := range plan.Delete {
		got = append(got, c.Path)
		if c.Path == "lib/1.0.0/lib.nuspec" && !slices.Equal(c.DependsOn, []int64{1}) {
			t.Errorf("the .nuspec must be deleted after the .nupkg: %v", c.DependsOn)
		}
	}
	if want := []string{"lib/1.0.0/lib.1.0.0.nupkg", "lib/1.0.0/lib.nuspec"}; !slices.Equal(got, want) {
		t.Errorf("delete = %v, want %v", got, want)
	}
}
