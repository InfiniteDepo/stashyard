// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"bytes"
	"testing"
)

// FuzzParseModuleFile checks that any MODULE.bazel is read without a panic, and that what it accepts is a valid
// module name and version.
func FuzzParseModuleFile(f *testing.F) {
	for _, s := range []string{
		`module(name = "rules_x", version = "1.2.3")`,
		"module(\n    name = 'm',  # c\n    version = \"\"\"1\"\"\",\n    compatibility_level = 1,\n)\n",
		`module(name = r"a\"b", version = "1", x = [1, (2, {3: 4})])`,
		"module(name = \"m\\\n\", version = \"1\")",
		`module(`,
		`"""`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := parseModuleFile(b)
		if err == nil && (!validName(d.Name) || !validVersion(d.Version) || d.CompatibilityLevel < 0) {
			t.Fatalf("accepted %+v", d)
		}
	})
}

// FuzzReadModuleArchive checks that any upload is read without a panic.
func FuzzReadModuleArchive(f *testing.F) {
	f.Add(archive(&testing.T{}, entry{name: "m-1/MODULE.bazel", body: `module(name = "m", version = "1")`}))
	f.Add([]byte{0x1f, 0x8b})
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _, _ = readModuleArchive(bytes.NewReader(b))
	})
}

// FuzzCompareVersions checks that the version order is an order: antisymmetric, and a version equals itself.
func FuzzCompareVersions(f *testing.F) {
	f.Add("1.0.0", "1.0.0-rc1")
	f.Add("1.a.0", "1.10")
	f.Add("0.0.0-20240101-abc+b", "0.0.0")
	f.Fuzz(func(t *testing.T, a, b string) {
		x, okA := compareVersions(a, b)
		y, okB := compareVersions(b, a)
		if okA != okB || x != -y {
			t.Fatalf("compareVersions(%q, %q) = %d, compareVersions(%q, %q) = %d", a, b, x, b, a, y)
		}
		if c, ok := compareVersions(a, a); ok && c != 0 {
			t.Fatalf("compareVersions(%q, %q) = %d", a, a, c)
		}
	})
}

// FuzzParseRegistryMeta checks that any metadata.json is read without a panic, keeping only valid versions.
func FuzzParseRegistryMeta(f *testing.F) {
	f.Add([]byte(`{"versions":["1.0"],"yanked_versions":{"1.0":"x"}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := parseRegistryMeta(b)
		if err != nil {
			return
		}
		for _, v := range m.Versions {
			if !validVersion(v) {
				t.Fatalf("kept %q", v)
			}
		}
	})
}
