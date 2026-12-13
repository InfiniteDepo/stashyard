// SPDX-License-Identifier: Apache-2.0

package cargo

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan sends users to the format's own client: the portal does not upload its packages.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadClient,
		Tool: "cargo publish",
		Why:  "a publish sends the crate's metadata with the crate file",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"crates.io"} }
