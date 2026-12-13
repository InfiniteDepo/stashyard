// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in Composer's
// version order. Package names are case-insensitive.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "composer", Ecosystem: "Packagist", NamespaceSep: "/"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Packagist", Feed: true, FeedPriority: 80, Compare: compareVersions,
		Prerelease: func(v string) bool { return prerelease.MatchString(patchVersion(v)) }, Normalize: strings.ToLower})
	// Dist archives are zips: their content is scanned.
	vuln.RegisterArchiveSuffixes(vuln.ZipArchive, ".zip")
}

func compareVersions(a, b string) (int, bool) { return vuln.Dotted(patchVersion(a), patchVersion(b)) }

var patchRE = regexp.MustCompile(`(?i)[-.]?(?:p|patch)(\d+)$`)

// patchVersion turns Composer's patch suffix into an extra numeric component, so 2.4.3-p2 sorts after 2.4.3 (and
// before 2.4.4) instead of as a pre-release.
func patchVersion(v string) string {
	if loc := patchRE.FindStringSubmatchIndex(v); loc != nil && loc[0] > 0 {
		return v[:loc[0]] + "." + v[loc[2]:loc[3]]
	}
	return v
}

// prerelease matches Composer stability suffixes (patch releases such as -p1 are handled before it).
var prerelease = regexp.MustCompile(`(?i)[-.]?(alpha|beta|a|b|rc|dev)\d*$|^dev-|-dev$`)
