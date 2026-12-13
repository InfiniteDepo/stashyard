// SPDX-License-Identifier: Apache-2.0

package apk

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".apk"},
		Folder: &format.FolderField{
			Label:       "Branch and repository",
			Hint:        "Where the package is listed; its architecture comes from the package.",
			Placeholder: "v3.20/main",
			Required:    true,
			Segments:    2,
		},
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"Alpine"} }
