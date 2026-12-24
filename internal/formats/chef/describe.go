// SPDX-License-Identifier: Apache-2.0

package chef

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan posts a cookbook tarball to the Supermarket share endpoint, which names the version from its metadata.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:     format.UploadPost,
		Accept:   []string{".tgz", ".tar.gz"},
		Endpoint: "api/v1/cookbooks",
		Note:     "Cookbook tarballs with one top directory; its metadata.json (or metadata.rb) names the cookbook and version.",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
