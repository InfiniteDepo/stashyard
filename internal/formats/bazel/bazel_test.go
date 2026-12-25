// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestParseModuleFile(t *testing.T) {
	ok := []struct {
		src  string
		want moduleDecl
	}{
		{`module(name = "rules_x", version = "1.2.3")`, moduleDecl{Name: "rules_x", Version: "1.2.3"}},
		{"# A comment: module(name = \"other\")\nmodule(\n    name = 'rules_x',  # the name\n    version = \"1.0.0.bcr.1\",\n" +
			"    compatibility_level = 2,\n    bazel_compatibility = [\">=7.0.0\"],\n)\nbazel_dep(name = \"a\", version = \"1\")\n",
			moduleDecl{Name: "rules_x", Version: "1.0.0.bcr.1", CompatibilityLevel: 2}},
		{"module(name = r\"a.b-c\", version = \"\"\"0.0.0-20240101-abcdef\"\"\")", moduleDecl{Name: "a.b-c", Version: "0.0.0-20240101-abcdef"}},
		{"x = 1; module(name = \"m\", version = \"2\",)", moduleDecl{Name: "m", Version: "2"}},
		{"module(name = \"m\", version = \"1\", repo_name = \"com_m\") \\\n", moduleDecl{Name: "m", Version: "1"}},
		{"bazel_dep(name = \"x\", version = \"1\")\nmodule(name = \"m\", version = \"1+build.5\")", moduleDecl{Name: "m", Version: "1+build.5"}},
	}
	for _, c := range ok {
		got, err := parseModuleFile([]byte(c.src))
		if err != nil || got != c.want {
			t.Errorf("parseModuleFile(%q) = %+v, %v; want %+v", c.src, got, err, c.want)
		}
	}
	for _, src := range []string{
		"",
		`bazel_dep(name = "x", version = "1")`,
		`module(name = "m")`,
		`module(version = "1")`,
		`module(name = "M", version = "1")`,
		`module(name = "m_", version = "1")`,
		`module(name = "m", version = "1..2")`,
		`module(name = "m", version = "1 2")`,
		`module(name = NAME, version = "1")`,
		`module(name = "m" + "n", version = "1")`,
		`module(name = "m", name = "n", version = "1")`,
		`module(name = "m", version = "1", compatibility_level = -1)`,
		`module(name = "m", version = "1", compatibility_level = "1")`,
		"module(name = \"m\", version = \"1\")\nmodule(name = \"m\", version = \"1\")",
		`module(name = "m", version = "1"`,
		`module(name = "m, version = "1")`,
		`module("m", "1")`,
	} {
		if d, err := parseModuleFile([]byte(src)); err == nil {
			t.Errorf("parseModuleFile(%q) = %+v, want an error", src, d)
		}
	}
	// module() only counts at the top level of a statement.
	if d, err := parseModuleFile([]byte("x.module(name = \"a\", version = \"1\")\nmodule(name = \"b\", version = \"2\")")); err != nil || d.Name != "b" {
		t.Errorf("an attribute module() = %+v, %v", d, err)
	}
}

func TestCompareVersions(t *testing.T) {
	ordered := []string{"0.1", "0.9", "0.10", "1.0-pre", "1.0-pre.1", "1.0-pre.a", "1.0", "1.0.0", "1.0.0.bcr.1",
		"1.0.1", "1.a", "1.b", "2", "10", "2023.01.01", "20230101"}
	for i := range ordered {
		for j := range ordered {
			c, ok := compareVersions(ordered[i], ordered[j])
			want := 0
			switch {
			case i < j:
				want = -1
			case i > j:
				want = 1
			}
			if !ok || c != want {
				t.Errorf("compareVersions(%s, %s) = %d, %v; want %d", ordered[i], ordered[j], c, ok, want)
			}
		}
	}
	if c, ok := compareVersions("1.0+a", "1.0+b"); !ok || c != 0 {
		t.Errorf("build metadata counted: %d %v", c, ok)
	}
	if _, ok := compareVersions("1..0", "1"); ok {
		t.Error("an invalid version compared")
	}
	if !isPrerelease("1.0-rc1") || isPrerelease("1.0") || isPrerelease("1.0+build-1") {
		t.Error("isPrerelease")
	}
	vs := []string{"1.10.0", "1.9.0", "1.10.0-rc1"}
	sortVersions(vs)
	if strings.Join(vs, " ") != "1.9.0 1.10.0-rc1 1.10.0" {
		t.Errorf("sortVersions = %v", vs)
	}
}

type entry struct {
	name, body string
	typ        byte
}

func archive(t *testing.T, entries ...entry) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		typ := e.typ
		if typ == 0 {
			typ = tar.TypeReg
		}
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: typ}
		if typ == tar.TypeXGlobalHeader {
			hdr = &tar.Header{Typeflag: typ, PAXRecords: map[string]string{"comment": "a commit"}}
		}
		if err := tw.WriteHeader(hdr); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(e.body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

func TestReadModuleArchive(t *testing.T) {
	mod := `module(name = "m", version = "1")`
	ok := []struct {
		entries []entry
		prefix  string
	}{
		{[]entry{{name: "MODULE.bazel", body: mod}, {name: "BUILD.bazel"}}, ""},
		{[]entry{{name: "./MODULE.bazel", body: mod}, {name: "./sub/MODULE.bazel", body: "x"}}, ""},
		{[]entry{{name: "MODULE.bazel", body: mod}, {name: "m/MODULE.bazel", body: "x"}}, ""}, // the top one counts
		{[]entry{{name: "pax_global_header", typ: tar.TypeXGlobalHeader}, {name: "m-1/", typ: tar.TypeDir},
			{name: "m-1/MODULE.bazel", body: mod}, {name: "m-1/sub/MODULE.bazel", body: "x"}}, "m-1"},
	}
	for _, c := range ok {
		src, prefix, err := readModuleArchive(bytes.NewReader(archive(t, c.entries...)))
		if err != nil || string(src) != mod || prefix != c.prefix {
			t.Errorf("readModuleArchive(%v) = %q, %q, %v", c.entries, src, prefix, err)
		}
	}
	for _, entries := range [][]entry{
		nil,
		{{name: "BUILD.bazel"}},
		{{name: "a/b/MODULE.bazel", body: mod}},
		{{name: "a/MODULE.bazel", body: mod}, {name: "b/MODULE.bazel", body: mod}},
		{{name: "a/MODULE.bazel", body: mod}, {name: "README"}},
		{{name: "MODULE.bazel", typ: tar.TypeSymlink}},
		{{name: "MODULE.bazel", body: mod}, {name: "./MODULE.bazel", body: mod}},
		{{name: "m/MODULE.bazel", body: mod}, {name: "m/MODULE.bazel", body: mod}},
	} {
		if _, _, err := readModuleArchive(bytes.NewReader(archive(t, entries...))); err == nil {
			t.Errorf("readModuleArchive(%v): want an error", entries)
		}
	}
	if _, _, err := readModuleArchive(strings.NewReader("not gzip")); err == nil {
		t.Error("not gzip: want an error")
	}
	big := archive(t, entry{name: "MODULE.bazel", body: strings.Repeat("#", maxModuleFile+1)})
	if _, _, err := readModuleArchive(bytes.NewReader(big)); err == nil || !strings.Contains(err.Error(), "too large") {
		t.Errorf("a large MODULE.bazel: %v", err)
	}
	defer func(n int64) { maxUnpacked = n }(maxUnpacked)
	maxUnpacked = 1 << 10
	huge := archive(t, entry{name: "data", body: strings.Repeat("x", 4<<10)}, entry{name: "MODULE.bazel", body: mod})
	if _, _, err := readModuleArchive(bytes.NewReader(huge)); err == nil || !strings.Contains(err.Error(), "unpacked") {
		t.Errorf("a large archive: %v", err)
	}
}

func TestChecksum(t *testing.T) {
	s := sha256.Sum256([]byte("x"))
	good := "sha256-" + base64.StdEncoding.EncodeToString(s[:])
	if c, err := checksum(good); err != nil || c.Name != "sha256" || !bytes.Equal(c.Sum, s[:]) {
		t.Errorf("checksum(%s) = %+v, %v", good, c, err)
	}
	if integrity("sha256:2d711642b726b04401627ca9fbac32f5c8530fb1903cc4db02258717921a4881") != good {
		t.Error("integrity")
	}
	for _, bad := range []string{"", "sha256", "sha256-", "sha256-!!", "md5-" + base64.StdEncoding.EncodeToString(s[:16]),
		"sha512-" + base64.StdEncoding.EncodeToString(s[:])} {
		if _, err := checksum(bad); err == nil {
			t.Errorf("checksum(%q): want an error", bad)
		}
	}
}

func TestArchiveLink(t *testing.T) {
	sum := sha256.Sum256(nil)
	sri := `"sha256-` + base64.StdEncoding.EncodeToString(sum[:]) + `"`
	rp := func(u string, hosts ...string) *repo.Repository {
		return &repo.Repository{Remote: &repo.RemoteConfig{URL: u, FileHosts: hosts}}
	}
	src := func(url string, extra string) source {
		s, err := parseSource([]byte(`{"url":"` + url + `","integrity":` + sri + extra + `}`))
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	cases := []struct {
		rp   *repo.Repository
		s    source
		file string
	}{
		{rp("https://bcr.bazel.build"), src("https://github.com/o/r/archive/v1.tar.gz", ""), "v1.tar.gz"},
		{rp("https://bcr.bazel.build"), src("https://github.com/o/r/releases/download/v1/r-v1.tar.gz", `,"type":"archive"`), "r-v1.tar.gz"},
		{rp("https://bcr.example.org"), src("https://github.com/o/r/archive/v1.tar.gz", ""), ""}, // not a default host here
		{rp("https://bcr.example.org", "files.example.org"), src("https://files.example.org/a/b.zip", ""), "b.zip"},
		{rp("http://bcr.example.org", "files.example.org"), src("http://files.example.org/a/b.zip", ""), "b.zip"},
		{rp("https://bcr.example.org", "files.example.org"), src("http://files.example.org/a/b.zip", ""), ""}, // plain http
		{rp("http://registry.example.org:8080"), src("http://registry.example.org:8080/files/a.tar.gz", ""), "a.tar.gz"},
		{rp("https://registry.example.org"), src("http://registry.example.org/files/a.tar.gz", ""), ""}, // plain http
		{rp("https://bcr.bazel.build"), src("http://github.com/o/r/archive/v1.tar.gz", ""), ""},         // plain http
		{rp("https://bcr.bazel.build"), src("https://user@github.com/o/r/archive/v1.tar.gz", ""), ""},   // credentials
		{rp("https://bcr.bazel.build"), src("https://github.com/o/r/archive/v1.tar.gz?x=1", ""), ""},    // a query
		{rp("https://bcr.bazel.build"), src("https://github.com/o/r/archive/", ""), ""},                 // no file
		{rp("https://bcr.bazel.build"), src("https://github.com/o/r/archive/v1.tar.gz", `,"type":"git_repository"`), ""},
		{rp("https://bcr.bazel.build"), src("file:///etc/passwd", ""), ""},
	}
	for _, c := range cases {
		_, file, ok := archiveLink(c.rp, c.s)
		if file != c.file || ok != (c.file != "") {
			t.Errorf("archiveLink(%s, %v) = %q, %v; want %q", c.rp.Remote.URL, c.s.str("url"), file, ok, c.file)
		}
	}
	s, _ := parseSource([]byte(`{"url":"https://github.com/o/r/archive/v1.tar.gz","integrity":"md5-x"}`))
	if _, _, ok := archiveLink(rp("https://bcr.bazel.build"), s); ok {
		t.Error("an archive without a usable integrity is fetched")
	}
}

func TestParseRegistryMeta(t *testing.T) {
	m, err := parseRegistryMeta([]byte(`{"homepage":"h","versions":["1.0","bad version","1.0","2.0"],"yanked_versions":{"1.0":"why","x y":"z"}}`))
	if err != nil || strings.Join(m.Versions, " ") != "1.0 2.0" || len(m.Yanked) != 1 || string(m.Other["homepage"]) != `"h"` {
		t.Errorf("parseRegistryMeta = %+v, %v", m, err)
	}
	for _, bad := range []string{"", "null", "[]", `{}`, `{"versions":"1.0"}`, `{"versions":[],"yanked_versions":[]}`} {
		if _, err := parseRegistryMeta([]byte(bad)); err == nil {
			t.Errorf("parseRegistryMeta(%s): want an error", bad)
		}
	}
}

func TestNames(t *testing.T) {
	for _, s := range []string{"a", "rules_go", "rules-go.v2", "a1"} {
		if !validName(s) {
			t.Errorf("validName(%q) = false", s)
		}
	}
	for _, s := range []string{"", "A", "1a", "a_", "a.", "a..b", "a/b", "_bazel", strings.Repeat("a", 65)} {
		if validName(s) {
			t.Errorf("validName(%q) = true", s)
		}
	}
	for _, s := range []string{"fix.patch", "BUILD.bazel", "a-1.0.tar.gz"} {
		if !validFile(s) {
			t.Errorf("validFile(%q) = false", s)
		}
	}
	for _, s := range []string{"", ".", "..", ".hidden", "a/b", "a b", "a\x00"} {
		if validFile(s) {
			t.Errorf("validFile(%q) = true", s)
		}
	}
	if !validOverlay("sub/BUILD.bazel") || !validOverlay(".bazelrc") || !validOverlay("sub/.bazelignore") || validOverlay("../x") ||
		validOverlay("a/./b") || validOverlay(".") || validOverlay("a//b") || validOverlay("/a") {
		t.Error("validOverlay")
	}
}
