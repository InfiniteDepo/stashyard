// SPDX-License-Identifier: Apache-2.0

package swift

import "github.com/infinitedepo/stashyard/internal/vuln"

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "swift", Ecosystem: "SwiftURL", NamespaceSep: "/"})
}
