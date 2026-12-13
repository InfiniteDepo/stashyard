// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Conan versions are
// dotted numbers; a "-" suffix is a revision, not a pre-release. Names are case-insensitive.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "conan", Ecosystem: "ConanCenter"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "ConanCenter", Feed: true, FeedPriority: 120, Compare: vuln.Dotted,
		Prerelease: vuln.WordPrerelease, Normalize: strings.ToLower})
}
