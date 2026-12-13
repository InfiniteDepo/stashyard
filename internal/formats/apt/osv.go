// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"fmt"
	"regexp"
	"strings"

	debver "github.com/knqyf263/go-deb-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks Debian and Ubuntu packages against the advisories of their release, in dpkg's
// version order. A "~" sorts before everything, so marks a pre-release. Their advisories name source packages.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "deb", Release: debEcosystem})
	order := vuln.VersionOrder{Prerelease: tilde,
		Compare: vuln.Wrap(debver.NewVersion, func(a, b debver.Version) int { return a.Compare(b) })}
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Debian", Feed: true, FeedPriority: 140, Compare: order.Compare,
		Prerelease: order.Prerelease, AdvisoryNames: vuln.BySource})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "Ubuntu", Feed: true, FeedPriority: 150, Compare: order.Compare,
		Prerelease: order.Prerelease, AdvisoryNames: vuln.BySource})
	// A package without a release still orders as dpkg orders versions (cleanup).
	vuln.RegisterVersionOrder("deb", order)
}

func tilde(v string) bool { return strings.Contains(v, "~") }

var debianCodenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

var distroVersionRE = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

func debEcosystem(ns, distro string) (string, error) {
	d := strings.TrimPrefix(strings.TrimPrefix(distro, "debian-"), "ubuntu-")
	switch ns {
	case "debian":
		if v, ok := debianCodenames[d]; ok {
			d = v
		}
		if m := distroVersionRE.FindString(d); m != "" {
			return "Debian:" + strings.Split(m, ".")[0], nil
		}
	case "ubuntu":
		if m := distroVersionRE.FindString(d); m != "" && strings.Contains(m, ".") {
			return "Ubuntu:" + m, nil
		}
	default:
		return "", fmt.Errorf("%w: deb namespace %q (debian and ubuntu are supported)", vuln.ErrUnsupported, ns)
	}
	return "", fmt.Errorf("%w: pkg:deb needs a distro qualifier with the release, e.g. distro=debian-12", vuln.ErrUnsupported)
}
