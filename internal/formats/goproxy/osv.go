// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Module versions are
// semantic versions with a "v". Module paths are case-sensitive, but package URLs lower-case the golang namespace
// (github.com/BurntSushi/toml becomes github.com/burntsushi/toml), so names are compared in lower case.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "golang", Ecosystem: "Go", NamespaceSep: "/"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Go", Feed: true, FeedPriority: 40, OwnSemverRanges: true, Prerelease: vuln.SemVerPrerelease,
		Normalize: strings.ToLower, Compare: func(a, b string) (int, bool) {
			return vuln.SemVer(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v"))
		}})
}
