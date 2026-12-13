// SPDX-License-Identifier: Apache-2.0

package maven

import "github.com/infinitedepo/stashyard/internal/vuln"

// The vulnerability gate checks packages against the OSV ecosystem of their package URL type.
func init() {
	vuln.RegisterPURLType(vuln.PURLType{Type: "maven", Ecosystem: "Maven", NamespaceSep: ":"})
}
