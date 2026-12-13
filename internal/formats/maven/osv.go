// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"cmp"
	"regexp"
	"strconv"
	"strings"

	mvn "github.com/masahiro331/go-mvn-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in Maven's version
// order. Java archives are zips, content-scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "maven", Ecosystem: "Maven", NamespaceSep: ":"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Maven", Feed: true, FeedPriority: 30, Compare: compareVersions,
		Prerelease: prerelease.MatchString})
	vuln.RegisterArchiveSuffixes(vuln.ZipArchive, ".jar", ".war", ".ear", ".aar")
}

// prerelease matches SNAPSHOT versions, qualifiers, and timestamped snapshots as deployed (1.0-20260101.120000-3).
var prerelease = regexp.MustCompile(`(?i)snapshot|(^|[0-9.-])(alpha|beta|milestone|rc|cr|preview|ea|m[0-9]+)([0-9]*)([.-]|$)|-\d{8}\.\d{6}-\d+$`)

// buildRE matches a timestamped snapshot build as deployed: 1.0-20260101.120000-3.
var buildRE = regexp.MustCompile(`^(.+)-(\d{8}\.\d{6})-(\d+)$`)

var compareMaven = vuln.Wrap(mvn.NewVersion, func(a, b mvn.Version) int { return a.Compare(b) })

// compareVersions orders versions as Maven does, and a timestamped snapshot build as its snapshot
// (1.0-20260101.120000-3 as 1.0-SNAPSHOT, so before 1.0), and builds of one snapshot by timestamp and build number,
// after the snapshot's plain name.
func compareVersions(a, b string) (int, bool) {
	split := func(v string) (string, string, int) {
		m := buildRE.FindStringSubmatch(v)
		if m == nil {
			return v, "", 0
		}
		n, err := strconv.Atoi(m[3])
		if err != nil {
			return v, "", 0
		}
		return m[1] + "-SNAPSHOT", m[2], n
	}
	ba, ta, na := split(a)
	bb, tb, nb := split(b)
	r, ok := compareMaven(ba, bb)
	if !ok || r != 0 {
		return r, ok
	}
	if r := strings.Compare(ta, tb); r != 0 {
		return r, true
	}
	return cmp.Compare(na, nb), true
}
