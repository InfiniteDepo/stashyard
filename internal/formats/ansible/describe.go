// SPDX-License-Identifier: Apache-2.0

package ansible

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan sends users to the format's own client: the portal does not upload its packages.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadClient,
		Tool: "ansible-galaxy collection publish",
		Why:  "a collection is published through the Galaxy import API",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
