// SPDX-License-Identifier: Apache-2.0

package conda

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".conda", ".tar.bz2"},
		Note:   "The package goes in the subdir its info/index.json names.",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"conda"} }
