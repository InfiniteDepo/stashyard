// SPDX-License-Identifier: Apache-2.0

package ansible

import "github.com/infinitedepo/stashyard/internal/vuln"

// Collection versions are semantic versions. OSV has no Ansible ecosystem; cleanup ranks collection versions with
// this order.
func init() {
	vuln.RegisterVersionOrder("ansible", vuln.VersionOrder{Compare: vuln.SemVer, Prerelease: vuln.SemVerPrerelease})
}
