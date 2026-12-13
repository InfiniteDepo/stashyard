// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. NuGet versions are
// dotted numbers with an optional SemVer pre-release; package IDs are case-insensitive. Packages are zips: their
// content is scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "nuget", Ecosystem: "NuGet"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "NuGet", Feed: true, FeedPriority: 60, Compare: vuln.Dotted,
		Prerelease: vuln.SemVerPrerelease, Normalize: strings.ToLower})
	vuln.RegisterArchiveSuffixes(vuln.ZipArchive, ".nupkg")
}
