// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"maps"
	"testing"

	// The formats register the package URL types the gate understands.
	_ "github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// TestRegisteredPURLTypes pins the full set, so a format that stops registering its type (a dropped osv.go) fails
// here instead of silently leaving its packages unchecked.
func TestRegisteredPURLTypes(t *testing.T) {
	want := map[string]string{
		"apk": "release", "deb": "release", "rpm": "release",
		"cargo": "crates.io", "composer": "Packagist", "conan": "ConanCenter", "cran": "CRAN", "gem": "RubyGems",
		"golang": "Go", "hex": "Hex", "maven": "Maven", "npm": "npm", "nuget": "NuGet", "pub": "Pub", "pypi": "PyPI",
		"swift": "SwiftURL",
	}
	if got := vuln.PURLTypes(); !maps.Equal(got, want) {
		t.Errorf("registered package URL types = %v, want %v", got, want)
	}
	// Each type's ecosystem orders its versions with a comparer registered for it, not the fallback.
	for typ, eco := range want {
		if _, ok := vuln.LookupEcosystem(eco); eco != "release" && !ok {
			t.Errorf("package URL type %s: ecosystem %s has no registered ordering", typ, eco)
		}
	}
}
