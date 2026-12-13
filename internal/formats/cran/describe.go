// SPDX-License-Identifier: Apache-2.0

package cran

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal upload files to a path in the repository.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:   format.UploadPath,
		Accept: []string{".tar.gz"},
		Prefix: "src/contrib",
		Note:   "Source packages named <package>_<version>.tar.gz. Upload binary packages with the API.",
	}
}

// Ecosystems are the OSV ecosystems osv.go registers for the format's packages.
func (Format) Ecosystems() []string { return []string{"CRAN"} }
