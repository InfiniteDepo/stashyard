// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"regexp"

	gem "github.com/aquasecurity/go-gem-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Box versions order as vagrant orders them, with Gem::Version, where a version with a letter is a pre-release.
// OSV has no Vagrant ecosystem; cleanup ranks box versions with this order.
func init() {
	vuln.RegisterVersionOrder("vagrant", vuln.VersionOrder{Compare: compareVersions, Prerelease: hasLetter.MatchString})
}

// compareVersions orders box versions as vagrant does.
var compareVersions = vuln.Wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })

var hasLetter = regexp.MustCompile(`[a-zA-Z]`)
