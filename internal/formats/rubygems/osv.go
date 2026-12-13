// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"regexp"

	gem "github.com/aquasecurity/go-gem-version"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type, in Gem::Version
// order. Gems are tars, content-scanned.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "gem", Ecosystem: "RubyGems"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "RubyGems", Feed: true, FeedPriority: 70, Compare: gemOrder,
		Prerelease: hasLetter.MatchString})
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".gem")
}

// gemOrder orders versions as Gem::Version does.
var gemOrder = vuln.Wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })

// hasLetter matches a gem pre-release version: any version with a letter in it.
var hasLetter = regexp.MustCompile(`[a-zA-Z]`)
