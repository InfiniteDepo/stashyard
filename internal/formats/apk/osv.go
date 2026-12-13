// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"fmt"
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks Alpine packages against the advisories of their release.
func init() { vuln.RegisterPURLType(vuln.PURLType{Type: "apk", Release: apkEcosystem}) }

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
