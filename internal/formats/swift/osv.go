// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type. Release versions
// are semantic versions. Names are repository URLs (github.com/ReactiveX/RxSwift), which Swift package URLs
// lower-case, so they are compared in lower case.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "swift", Ecosystem: "SwiftURL", NamespaceSep: "/"})
	vuln.RegisterEcosystem(vuln.Ecosystem{Name: "SwiftURL", Feed: true, FeedPriority: 100, Compare: vuln.SemVer,
		Prerelease: vuln.SemVerPrerelease, Normalize: strings.ToLower})
}
