// SPDX-License-Identifier: Apache-2.0

package pub

import "github.com/infinitedepo/stashyard/internal/vuln"

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Pub versions are
// semantic versions.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "pub", Ecosystem: ecosystem})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: ecosystem, Feed: true, FeedPriority: 90, Compare: vuln.SemVer,
		Prerelease: vuln.SemVerPrerelease})
}
