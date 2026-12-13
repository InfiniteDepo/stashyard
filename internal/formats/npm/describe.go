// SPDX-License-Identifier: Apache-2.0

package npm

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan sends users to the format's own client: the portal does not upload its packages.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadClient,
		Tool: "npm publish",
		Why:  "a publish sends the package.json metadata the registry needs along with the tarball",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"npm"} }
