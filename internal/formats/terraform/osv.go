// SPDX-License-Identifier: Apache-2.0

package terraform

import "github.com/infinitedepo/stashyard/internal/vuln"

// Terraform modules and providers have semantic versions. OSV has no Terraform advisories, so the ecosystem only
// orders versions (for cleanup) and has no feed.
func init() {
	tf := vuln.Ecosystem{Name: "Terraform", Compare: vuln.SemVer, Prerelease: vuln.SemVerPrerelease}
	vuln.RegisterEcosystem(tf)
	vuln.RegisterVersionOrder("terraform", tf.Order())
}
