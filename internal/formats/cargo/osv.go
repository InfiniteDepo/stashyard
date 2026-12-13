// SPDX-License-Identifier: Apache-2.0

package cargo

import "github.com/infinitedepo/stashyard/internal/vuln"

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Crate versions are
// semantic versions. Crate files are gzipped tars, content-scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "cargo", Ecosystem: "crates.io"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "crates.io", Feed: true, FeedPriority: 50, Compare: vuln.SemVer,
		Prerelease: vuln.SemVerPrerelease})
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".crate")
}
