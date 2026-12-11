// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"testing"
)

func TestGlobMatch(t *testing.T) {
	for _, c := range []struct {
		pattern, s string
		fold, want bool
	}{
		{"zlib", "zlib", false, true},
		{"zlib", "zlib-ng", false, false},
		{"zlib*", "zlib-ng", false, true},
		{"z?ib", "zlib", false, true},
		{"*", "", false, true},
		{"ZLIB", "zlib", true, true},
		{"ZLIB", "zlib", false, false},
		{"zlib/1.*@_/_", "zlib/1.3.1@_/_", false, true},
		{"*a*b*", "xaxxbx", false, true},
		{"*a*b", "xaxxbx", false, false},
	} {
		if got := globMatch(c.pattern, c.s, c.fold); got != c.want {
			t.Errorf("globMatch(%q, %q, %v) = %v", c.pattern, c.s, c.fold, got)
		}
	}
}

func TestParseRef(t *testing.T) {
	for s, want := range map[string]string{
		"zlib/1.3.1@_/_":           "zlib/1.3.1/_/_",
		"zlib/1.3.1":               "zlib/1.3.1/_/_",
		"hello/1.0@example/stable": "hello/1.0/example/stable",
	} {
		if f, ok := parseRef(s); !ok || f.path() != want {
			t.Errorf("parseRef(%q) = %q, %v", s, f.path(), ok)
		}
	}
	for _, s := range []string{"zlib", "Zlib/1.0", "_conan/1.0", "zlib/1.0@user", "zlib/_", "../x/1.0", "zlib/1.0@a/b/c"} {
		if f, ok := parseRef(s); ok {
			t.Errorf("parseRef(%q) = %q, want a refusal", s, f.path())
		}
	}
}

func TestParseInfo(t *testing.T) {
	info := parseInfo("[settings]\narch=x86_64\nos=Linux\n[options]\nshared=False\n[requires]\nzlib/1.3.Z\n")
	if info.Settings["arch"] != "x86_64" || info.Settings["os"] != "Linux" || info.Options["shared"] != "False" ||
		len(info.Requires) != 1 || info.Requires[0] != "zlib/1.3.Z" || info.Content == "" {
		t.Errorf("parseInfo = %+v", info)
	}
}

func TestScopes(t *testing.T) {
	f := ref{name: "hello", version: "1.0", user: "_", channel: "_"}
	recipe := scope{ref: f, rrev: "abc"}
	pkg := scope{ref: f, rrev: "abc", pkgid: "def", prev: "123"}
	for _, c := range [][2]string{
		{recipe.dir(), "hello/1.0/_/_/abc/export/"},
		{pkg.dir(), "hello/1.0/_/_/abc/package/def/123/"},
		{recipe.api(), "hello/1.0/_/_/revisions/abc"},
		{pkg.api(), "hello/1.0/_/_/revisions/abc/packages/def/revisions/123"},
		{recipe.purl(), "pkg:conan/hello@1.0?rrev=abc"},
		{scope{ref: ref{"hello", "1.0", "example", "stable"}, rrev: "abc", pkgid: "def", prev: "123"}.purl(),
			"pkg:conan/hello@1.0?user=example&channel=stable&rrev=abc&prev=123"},
		{revs{ref: f}.api(), "hello/1.0/_/_/revisions"},
		{revs{ref: f, rrev: "abc", pkgid: "def"}.api(), "hello/1.0/_/_/revisions/abc/packages/def/revisions"},
	} {
		if c[0] != c[1] {
			t.Errorf("got %q, want %q", c[0], c[1])
		}
	}
}
