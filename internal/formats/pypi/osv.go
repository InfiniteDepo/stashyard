// SPDX-License-Identifier: Apache-2.0

package pypi

import (
	pep440 "github.com/aquasecurity/go-pep440-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in PEP 440 order, by
// their PEP 503 names. Wheels and eggs are zips, source distributions gzipped tars or zips: their content is scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "pypi", Ecosystem: "PyPI"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "PyPI", Feed: true, FeedPriority: 20, Prerelease: vuln.PEP440Prerelease,
		Normalize: normalize,
		Compare:   vuln.Wrap(pep440.Parse, func(a, b pep440.Version) int { return a.Compare(b) })})
	vuln.RegisterArchiveSuffixes(vuln.ZipArchive, ".whl", ".egg", ".zip")
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".tar.gz")
}
