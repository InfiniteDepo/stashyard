// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Module versions are
// semantic versions with a "v".
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "golang", Ecosystem: "Go", NamespaceSep: "/"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Go", Feed: true, FeedPriority: 40, OwnSemverRanges: true, Prerelease: vuln.SemVerPrerelease,
		Compare: func(a, b string) (int, bool) {
			return vuln.SemVer(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v"))
		}})
}
