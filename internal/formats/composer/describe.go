// SPDX-License-Identifier: Apache-2.0

package composer

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".zip"},
		Note:   "A zip archive with composer.json; its name and version name the package.",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"Packagist"} }
