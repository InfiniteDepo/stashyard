// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"fmt"
	"regexp"
	"strings"

	rpmver "github.com/knqyf263/go-rpm-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks AlmaLinux and Rocky Linux packages against the advisories of their release, in
// rpm's version order. Red Hat has no feed here; its ordering serves packages without a release (cleanup). A "~"
// sorts before everything, so marks a pre-release.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "rpm", Release: rpmEcosystem})
	for _, eco := range []struct {
		name string
		feed bool
	}{{"AlmaLinux", true}, {"Rocky Linux", true}, {"Red Hat", false}} {
		vuln.RegisterEcosystem(vuln.Ecosystem{Name: eco.name, Feed: eco.feed, Compare: compareVersions,
			Prerelease: func(v string) bool { return strings.Contains(v, "~") }})
	}
}

// compareVersions orders versions as rpm does; every string is a version.
func compareVersions(a, b string) (int, bool) {
	return rpmver.NewVersion(a).Compare(rpmver.NewVersion(b)), true
}

var distroVersionRE = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

func rpmEcosystem(ns, distro string) (string, error) {
	names := map[string]string{"almalinux": "AlmaLinux", "rocky": "Rocky Linux", "rocky-linux": "Rocky Linux"}
	eco, ok := names[ns]
	if !ok {
		return "", fmt.Errorf("%w: rpm namespace %q (almalinux and rocky are supported)", vuln.ErrUnsupported, ns)
	}
	m := distroVersionRE.FindString(distro)
	if m == "" {
		return "", fmt.Errorf("%w: pkg:rpm needs a distro qualifier with the release, e.g. distro=almalinux-9", vuln.ErrUnsupported)
	}
	return eco + ":" + strings.Split(m, ".")[0], nil
}
