// SPDX-License-Identifier: Apache-2.0

package conda

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	channel := t.CredentialURL() // conda takes credentials from the channel URL.
	out := []format.Snippet{
		{
			Title: "Use the channel first, ahead of the others (write your user name and API key in place of $USER and $API_KEY)",
			Code:  "conda config --add channels " + channel + "\nconda config --set channel_priority strict",
		},
		{Title: "Install a package", Code: "conda install --override-channels -c " + channel + " my-package"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a package (stored in the subdir its info/index.json names)",
			Code:  `curl -f -u "$USER:$API_KEY" -T my-package-1.0-0.conda ` + t.URL + "/my-package-1.0-0.conda",
		})
	}
	return out
}
