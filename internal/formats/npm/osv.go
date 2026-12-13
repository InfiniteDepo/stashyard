// SPDX-License-Identifier: Apache-2.0

package npm

import (
	npmver "github.com/aquasecurity/go-npm-version/pkg"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in npm's version
// order. Package tarballs are content-scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "npm", Ecosystem: "npm", NamespaceSep: "/"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "npm", Feed: true, FeedPriority: 10, OwnSemverRanges: true, Prerelease: vuln.SemVerPrerelease,
		Compare: vuln.Wrap(npmver.NewVersion, func(a, b npmver.Version) int { return a.Compare(b) })})
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".tgz")
}
