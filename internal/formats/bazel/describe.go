// SPDX-License-Identifier: Apache-2.0

package bazel

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan posts a module's source archive to the publish endpoint, which names the version from its MODULE.bazel.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:     format.UploadPost,
		Accept:   []string{".tar.gz", ".tgz"},
		Endpoint: "api/modules",
		Note:     "Source archives with MODULE.bazel at the top or in one top directory; its module() names the module and version.",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
