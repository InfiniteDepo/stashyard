// SPDX-License-Identifier: Apache-2.0

package apt

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".deb"},
		Folder: &format.FolderField{
			Label:       "Distribution and component",
			Hint:        "Where the package is listed; its architecture comes from the package.",
			Placeholder: "stable/main",
			Required:    true,
			Segments:    2,
		},
		Prefix: "upload",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"Debian", "Ubuntu"} }
