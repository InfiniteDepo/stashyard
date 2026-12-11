// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"archive/zip"
	"bytes"
	"slices"
	"testing"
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
