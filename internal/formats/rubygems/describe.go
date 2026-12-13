// SPDX-License-Identifier: Apache-2.0

package rubygems

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal post files to the format's publish endpoint.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:     format.UploadPost,
		Accept:   []string{".gem"},
		Endpoint: "api/v1/gems",
		Note:     "Gems built with gem build; the specification names the gem and version.",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"RubyGems"} }
