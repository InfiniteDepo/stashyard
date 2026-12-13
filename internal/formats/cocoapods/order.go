// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"regexp"

	gem "github.com/aquasecurity/go-gem-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Pod versions order as CocoaPods orders them, with Gem::Version, where a version with a letter is a pre-release.
// OSV has no CocoaPods ecosystem; cleanup ranks pod versions with this order.
func init() {
	vuln.RegisterVersionOrder("cocoapods", vuln.VersionOrder{Prerelease: regexp.MustCompile(`[a-zA-Z]`).MatchString,
		Compare: vuln.Wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })})
}
