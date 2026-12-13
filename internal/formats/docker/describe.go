// SPDX-License-Identifier: Apache-2.0

package docker

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan sends users to the format's own client: the portal does not upload its packages.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadClient,
		Tool: "docker push",
		Why:  "an image is a manifest and its layers, pushed blob by blob",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
