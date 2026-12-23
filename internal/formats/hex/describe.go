// SPDX-License-Identifier: Apache-2.0

package hex

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan sends users to the format's own clients: the portal does not upload its packages.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadClient,
		Tool: "mix hex.publish",
		Why:  "a package tarball is built and published by mix or rebar3 through the Hex API",
	}
}

// Ecosystems returns the OSV ecosystem of Hex packages.
func (Format) Ecosystems() []string { return []string{ecosystem} }
