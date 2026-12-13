// SPDX-License-Identifier: Apache-2.0

package helm

import "github.com/infinitedepo/stashyard/internal/format"

// UploadPlan has the portal post files to the format's publish endpoint.
func (Format) UploadPlan() format.UploadPlan {
	return format.UploadPlan{
		Kind:     format.UploadPost,
		Accept:   []string{".tgz"},
		Endpoint: "api/charts",
		Note:     "Chart archives from helm package; Chart.yaml names the chart and version.",
	}
}

// Ecosystems is empty: the format's packages have no OSV ecosystem.
func (Format) Ecosystems() []string { return nil }
