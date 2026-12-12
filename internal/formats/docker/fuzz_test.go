// SPDX-License-Identifier: Apache-2.0

package docker

import "testing"

func FuzzSplitPath(f *testing.F) {
	for _, s := range []string{"team/app/manifests/1.0", "a/blobs/sha256:00", "x/blobs/uploads/123", "tags/list/tags/list", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		name, _, _, ok := splitPath(p)
		if ok && name == "" {
			t.Errorf("splitPath(%q) accepted an empty name", p)
		}
	})
}

func FuzzParseChallenge(f *testing.F) {
	f.Add(`Bearer realm="https://auth.example.org/token",service="registry.example.org",scope="repository:a:pull"`)
	f.Add(`Basic realm="x"`)
	f.Fuzz(func(t *testing.T, h string) { _, _ = parseChallenge(h) })
}
