// SPDX-License-Identifier: Apache-2.0

package puppet

import "github.com/infinitedepo/stashyard/internal/vuln"

// Module versions are semantic versions. OSV has no Puppet ecosystem; cleanup ranks module releases with
// this order.
func init() {
	vuln.RegisterVersionOrder(Name, vuln.VersionOrder{Compare: vuln.SemVer, Prerelease: vuln.SemVerPrerelease})
}
