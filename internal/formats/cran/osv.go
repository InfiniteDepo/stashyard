// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"cmp"
	"regexp"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in R's version
// order. CRAN versions are numeric; 1.2-3 is a release, so none is a pre-release.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "cran", Ecosystem: ecosystem})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: ecosystem, Feed: true, FeedPriority: 110, Compare: compareVersions})
	// Source packages are gzipped tars: their content is scanned.
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".tar.gz")
}

// versionSep separates the numbers of an R package version.
var versionSep = regexp.MustCompile(`[.-]`)

// compareVersions compares R package versions as R does (package_version): numbers separated by "." or "-",
// compared one by one as integers, a version that is a prefix of another sorting lower (1.0 < 1.0-1 < 1.0.2).
func compareVersions(a, b string) (int, bool) {
	parse := func(v string) ([]int, bool) {
		var out []int
		for _, p := range versionSep.Split(v, -1) {
			n, err := strconv.Atoi(p)
			if err != nil || p[0] < '0' || p[0] > '9' {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	va, ok := parse(a)
	if !ok {
		return 0, false
	}
	vb, ok := parse(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < len(va) && i < len(vb); i++ {
		if c := cmp.Compare(va[i], vb[i]); c != 0 {
			return c, true
		}
	}
	return cmp.Compare(len(va), len(vb)), true
}
