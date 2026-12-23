// SPDX-License-Identifier: Apache-2.0

package hex

import "github.com/infinitedepo/stashyard/internal/vuln"

// ecosystem is the OSV ecosystem of Hex packages.
const ecosystem = "Hex"

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Hex versions are
// semantic versions.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "hex", Ecosystem: ecosystem})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: ecosystem, Feed: true, FeedPriority: 130, Compare: vuln.SemVer,
		Prerelease: vuln.SemVerPrerelease})
}
