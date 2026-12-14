// SPDX-License-Identifier: Apache-2.0

package rpm

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".rpm"},
		Folder: &format.FolderField{
			Label:       "Folder",
			Hint:        "The repository directory clients point at, e.g. el9/x86_64. The file is named from its header.",
			Placeholder: "el9/x86_64",
		},
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string {
	return []string{"AlmaLinux", "Rocky Linux", "Red Hat", "Amazon Linux", "SUSE Linux Enterprise", "openSUSE Leap"}
}
