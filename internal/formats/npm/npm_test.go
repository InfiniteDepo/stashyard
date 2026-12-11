// SPDX-License-Identifier: Apache-2.0

package npm

import "testing"

func TestTarballURL(t *testing.T) {
	for _, tc := range []struct{ base, tarball, want string }{
		{"https://registry.example.org", "https://registry.example.org/a/-/a-1.0.0.tgz", "https://registry.example.org/a/-/a-1.0.0.tgz"},
		// The upstream's scheme wins, so credentials never travel over http.
		{"https://registry.example.org", "http://registry.example.org/a/-/a-1.0.0.tgz", "https://registry.example.org/a/-/a-1.0.0.tgz"},
		{"https://u:p@registry.example.org", "http://registry.example.org/a/-/a-1.0.0.tgz", "https://u:p@registry.example.org/a/-/a-1.0.0.tgz"},
		// Another host: the same path on the upstream, under its path prefix.
		{"https://mirror.example.org/npm", "https://registry.example.org/a/-/a-1.0.0.tgz", "https://mirror.example.org/npm/a/-/a-1.0.0.tgz"},
		{"https://mirror.example.org/npm/", "https://registry.example.org/npm/a/-/a-1.0.0.tgz", "https://mirror.example.org/npm/a/-/a-1.0.0.tgz"},
		// A package whose name starts like the prefix is not under it.
		{"https://mirror.example.org/npm", "https://registry.example.org/npmlog/-/npmlog-1.0.0.tgz", "https://mirror.example.org/npm/npmlog/-/npmlog-1.0.0.tgz"},
		{"https://registry.example.org", "/a/-/a-1.0.0.tgz", "https://registry.example.org/a/-/a-1.0.0.tgz"},
	} {
		got, err := tarballURL(tc.base, tc.tarball)
		if err != nil || got != tc.want {
			t.Errorf("tarballURL(%s, %s) = %s, %v; want %s", tc.base, tc.tarball, got, err, tc.want)
		}
	}
}

func TestValidTag(t *testing.T) {
	for tag, ok := range map[string]bool{
		"latest": true, "next": true, "beta-2": true, "release_candidate": true,
		"": false, "1.0.0": false, "v1": false, "1": false, "^1.2": false, "~1": false, ">=2": false, "1.x": false,
		"x": false, "*": false, "a b": false, "a/b": false, "1.0.0 || 2": false,
	} {
		if validTag(tag) != ok {
			t.Errorf("validTag(%q) = %v", tag, !ok)
		}
	}
}
