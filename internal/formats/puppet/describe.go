// SPDX-License-Identifier: Apache-2.0

package puppet

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan posts a module to the Forge publish endpoint, which names the release from its metadata.json.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:     format.UploadPost,
		Accept:   []string{".tar.gz"},
		Endpoint: "v3/releases",
		Note:     "Modules built with pdk build or puppet module build; metadata.json names the module and version.",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
