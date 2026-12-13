// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks AlmaLinux and Rocky Linux packages against the advisories of their release.
func init() { vuln.RegisterPURLType(vuln.PURLType{Type: "rpm", Release: rpmEcosystem}) }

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
