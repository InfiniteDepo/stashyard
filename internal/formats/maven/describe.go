// SPDX-License-Identifier: Apache-2.0

package maven

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadPath,
		Folder: &format.FolderField{
			Label:       "Folder",
			Hint:        "The group, artifact and version as folders. Upload the POM with the artifact; checksums are added for you.",
			Placeholder: "org/example/lib/1.0.0",
			Required:    true,
		},
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"Maven"} }
