// SPDX-License-Identifier: Apache-2.0

package chef

import "github.com/infinitedepo/stashyard/internal/vuln"

// Cookbook versions are stored as x.y.z, which order as semantic versions without pre-releases. OSV has no Chef
// ecosystem; cleanup ranks cookbook versions with this order.
func init() {
	vuln.RegisterVersionOrder(Name, vuln.VersionOrder{Compare: vuln.SemVer})
}
