// SPDX-License-Identifier: Apache-2.0

package cran

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	// R takes credentials from the repository URL.
	out := []format.Snippet{
		{
			Title: "Use the repository (in ~/.Rprofile; write your user name and API key in place of $USER and $API_KEY)",
			Code:  `options(repos = c(stashyard = "` + t.CredentialURL() + `"))`,
		},
		{Title: "Install a package", Code: `install.packages("mypackage")`},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a source package built with R CMD build",
			Code:  `curl -f -u "$USER:$API_KEY" -T mypackage_1.0.0.tar.gz ` + t.URL + "/src/contrib/mypackage_1.0.0.tar.gz",
		})
	}
	return out
}
