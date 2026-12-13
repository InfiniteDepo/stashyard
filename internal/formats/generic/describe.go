// SPDX-License-Identifier: Apache-2.0

package generic

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind: format.UploadPath,
		Folder: &format.FolderField{
			Label: "Folder",
			Hint:  "Where in the repository the files go, e.g. releases/1.0. Empty means the top level.",
		},
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
