// SPDX-License-Identifier: Apache-2.0

package helm

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{
		{
			Title: "Add the chart repository",
			Code:  "helm repo add stashyard " + t.URL + ` --username "$USER" --password "$API_KEY"` + "\nhelm repo update",
		},
		{Title: "Install a chart", Code: "helm install my-release stashyard/my-chart"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a packaged chart (ChartMuseum API, also used by helm cm-push)",
			Code:  `curl -f -u "$USER:$API_KEY" --data-binary @my-chart-1.0.0.tgz ` + t.URL + "/api/charts",
		})
	}
	return out
}
