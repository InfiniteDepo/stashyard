// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	rpmver "github.com/knqyf263/go-rpm-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks AlmaLinux and Rocky Linux packages against the advisories of their release, in
// rpm's version order. Rocky Linux advisories name source packages in older records and binary packages in newer
// ones, and AlmaLinux advisories binary packages, all with the versions the source and binaries share, so packages
// match on both. Red Hat Enterprise Linux, Amazon Linux, SUSE Linux Enterprise and openSUSE Leap have no OSV feed
// here: their advisories come from the Trivy DB (vulnerabilities.trivyDB), which names binary packages. A "~"
// sorts before everything, so marks a pre-release.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "rpm", Release: rpmEcosystem, Version: epochVersion, SourceName: sourceName})
	order := vuln.VersionOrder{Compare: compareVersions, Prerelease: func(v string) bool { return strings.Contains(v, "~") }}
	for _, eco := range []struct {
		name     string
		feed     bool
		priority int
	}{{"AlmaLinux", true, 170}, {"Rocky Linux", true, 180}, {"Red Hat", false, 0}, {"Amazon Linux", false, 0},
		{"SUSE Linux Enterprise", false, 0}, {"openSUSE Leap", false, 0}} {
		vuln.RegisterEcosystem(vuln.Ecosystem{Name: eco.name, Feed: eco.feed, FeedPriority: eco.priority,
			Compare: order.Compare, Prerelease: order.Prerelease, AdvisoryNames: vuln.ByNameAndSource})
	}
	// A package without a release still orders as rpm orders versions (cleanup).
	vuln.RegisterVersionOrder("rpm", order)
}

// epochVersion is a version as OSV writes RPM versions, with the epoch qualifier in front (1:3.0.7-24.el9). Cleanup
// orders versions of packages without a release the same way: the epoch orders before the version.
func epochVersion(v string, q map[string]string) string {
	if e := q["epoch"]; e != "" && e != "0" && !strings.Contains(v, ":") {
		return e + ":" + v
	}
	return v
}

// sourceName is the source package an upstream qualifier names: as written, or as a source RPM file name
// (openssl-3.0.7-27.el9.src.rpm), as other tools write it.
func sourceName(upstream string) string {
	for _, ext := range []string{".src.rpm", ".nosrc.rpm"} {
		if base, ok := strings.CutSuffix(upstream, ext); ok {
			// <name>-<version>-<release>: the name may contain dashes, the version and release do not.
			if i := strings.LastIndex(base, "-"); i > 0 {
				if j := strings.LastIndex(base[:i], "-"); j > 0 {
					return base[:j]
				}
			}
			return ""
		}
	}
	return upstream
}

// compareVersions orders versions as rpm does; every string is a version.
func compareVersions(a, b string) (int, bool) {
	return rpmver.NewVersion(a).Compare(rpmver.NewVersion(b)), true
}

var distroVersionRE = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

// rpmEcosystems are the ecosystems of package URL namespaces, and whether their releases keep the minor version
// (SUSE's service packs: 15.5).
var rpmEcosystems = map[string]struct {
	name  string
	minor bool
}{
	"almalinux": {"AlmaLinux", false}, "rocky": {"Rocky Linux", false}, "rocky-linux": {"Rocky Linux", false},
	"redhat": {"Red Hat", false}, "rhel": {"Red Hat", false},
	"amzn": {"Amazon Linux", false}, "amazon": {"Amazon Linux", false},
	"suse": {"SUSE Linux Enterprise", true}, "sles": {"SUSE Linux Enterprise", true},
	"opensuse": {"openSUSE Leap", true}, "opensuse-leap": {"openSUSE Leap", true},
}

func rpmEcosystem(ns, distro string) (string, error) {
	eco, ok := rpmEcosystems[ns]
	if !ok {
		return "", fmt.Errorf("%w: rpm namespace %q (almalinux, rocky, redhat, amzn, suse and opensuse are supported)", vuln.ErrUnsupported, ns)
	}
	m := distroVersionRE.FindString(distro)
	if m == "" {
		return "", fmt.Errorf("%w: pkg:rpm needs a distro qualifier with the release, e.g. distro=almalinux-9", vuln.ErrUnsupported)
	}
	if !eco.minor {
		m = strings.Split(m, ".")[0]
	}
	if eco.name == "Amazon Linux" {
		m = amazonRelease(m)
	}
	return eco.name + ":" + m, nil
}

// amazonRelease maps an Amazon Linux release to the Trivy DB's: Amazon Linux 1's releases are named by date
// (2018.03, whose major part is 2018), Amazon Linux 2 is 2, and those since are named by year (2023).
func amazonRelease(major string) string {
	if y, err := strconv.Atoi(major); err == nil && y >= 2010 && y < 2022 {
		return "1"
	}
	return major
}
