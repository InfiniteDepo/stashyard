// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"fmt"
	"regexp"
	"strings"

	apkver "github.com/knqyf263/go-apk-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks Alpine packages against the advisories of their release, in apk's version order.
// Their advisories name source packages (a package's origin).
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "apk", Release: apkEcosystem})
	alpine := vuln.Ecosystem{Name: "Alpine", Feed: true, FeedPriority: 160, Prerelease: prerelease.MatchString,
		AdvisoryNames: vuln.BySource,
		Compare:       vuln.Wrap(apkver.NewVersion, func(a, b apkver.Version) int { return a.Compare(b) })}
	vuln.RegisterEcosystem(alpine)
	// A package without a release still orders as apk orders versions (cleanup).
	vuln.RegisterVersionOrder("apk", alpine.Order())
}

// prerelease matches apk's pre-release suffixes: 1.0_rc2.
var prerelease = regexp.MustCompile(`_(alpha|beta|pre|rc)[0-9]*`)

func apkEcosystem(ns, distro string) (string, error) {
	if ns != "alpine" {
		return "", fmt.Errorf("%w: apk namespace %q (alpine is supported)", vuln.ErrUnsupported, ns)
	}
	d := strings.TrimPrefix(strings.TrimPrefix(distro, "alpine-"), "v")
	parts := strings.Split(d, ".")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("%w: pkg:apk needs a distro qualifier with the release, e.g. distro=3.20.3", vuln.ErrUnsupported)
	}
	return "Alpine:v" + parts[0] + "." + parts[1], nil
}
