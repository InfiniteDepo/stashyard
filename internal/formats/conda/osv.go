// SPDX-License-Identifier: Apache-2.0

package conda

import "github.com/infinitedepo/stashyard/internal/vuln"

// Conda packages order by conda's VersionOrder, with PEP 440 style pre-releases. OSV has no conda advisories, so
// the ecosystem only orders versions (for cleanup) and has no feed.
func init() {
	conda := vuln.Ecosystem{Name: "conda", Prerelease: vuln.PEP440Prerelease,
		Compare: vuln.Wrap(parseCondaVersion, func(a, b condaVersion) int { return a.Compare(b) })}
	vuln.RegisterEcosystem(conda)
	vuln.RegisterVersionOrder("conda", conda.Order())
}
