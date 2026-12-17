// SPDX-License-Identifier: Apache-2.0

package pathmatch

import (
	"strings"
	"testing"
)

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"a/b", "a/b", true},
		{"a/b", "a/c", false},
		{"*", "file.txt", true},
		{"*", "dir/file.txt", false},
		{"*.jar", "app.jar", true},
		{"*.jar", "lib/app.jar", false},
		{"**", "", true},
		{"**", "a/b/c", true},
		{"**/*.jar", "app.jar", true},
		{"**/*.jar", "com/example/app.jar", true},
		{"**/*.jar", "com/example/app.pom", false},
		{"snapshots/**", "snapshots", true},
		{"snapshots/**", "snapshots/a/b", true},
		{"snapshots/**", "snapshotsx/a", false},
		{"feature/*/**", "feature/x/build/1", true},
		{"feature/*/**", "feature/x", true},
		{"feature/*/**", "feature", false},
		{"com/example/app/**", "com/example/app/1.0/app-1.0.jar", true},
		{"dev/*", "dev/latest", true},
		{"dev/*", "dev/a/b", false},
		{"v?.0", "v1.0", true},
		{"v?.0", "v10.0", false},
		{"a?b", "a/b", false},
		{"a/**/z", "a/z", true},
		{"a/**/z", "a/b/c/z", true},
		{"a/**/z", "a/b/c/y", false},
		{"", "", true},
		{"", "a", false},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.path); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestAny(t *testing.T) {
	if !Any([]string{"*.pom", "**/*.jar"}, "a/b.jar") {
		t.Error("Any should match second pattern")
	}
	if Any(nil, "x") {
		t.Error("Any of no patterns should be false")
	}
}

func FuzzMatch(f *testing.F) {
	f.Add("**/*.jar", "com/example/app.jar")
	f.Add("a/**", "a")
	f.Fuzz(func(t *testing.T, pattern, path string) {
		if len(pattern) > 64 || len(path) > 256 {
			return
		}
		_ = Match(pattern, path) // must not panic or hang
		if !Match(path, path) && !containsMeta(path) {
			t.Errorf("literal %q does not match itself", path)
		}
	})
}

func containsMeta(s string) bool {
	for _, c := range s {
		if c == '*' || c == '?' {
			return true
		}
	}
	return false
}

func TestValidate(t *testing.T) {
	for _, ok := range []string{"**", "a/**", "**/*.jar", "a/**/b/*.zip", "*.jar", "a?c"} {
		if err := Validate(ok); err != nil {
			t.Errorf("Validate(%q) = %v", ok, err)
		}
	}
	long := strings.Repeat("a", MaxPatternLength)
	if err := Validate(long); err != nil {
		t.Errorf("Validate of %d bytes = %v", len(long), err)
	}
	if err := Validate(strings.Repeat("*a", MaxWildcards)); err != nil {
		t.Errorf("Validate of %d wildcards = %v", MaxWildcards, err)
	}
	for _, bad := range []string{"releases/**.jar", "releases/**-final.zip", "**.pom", "a/b**", long + "a",
		strings.Repeat("*a", MaxWildcards) + "?", strings.Repeat("**/", MaxWildcards+1)} {
		if err := Validate(bad); err == nil {
			t.Errorf("Validate(%q) = nil", bad)
		}
	}
}
