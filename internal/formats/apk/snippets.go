// SPDX-License-Identifier: Apache-2.0

package apk

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	url, name := t.URL, t.Repo.Name
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Trust the repository's signing key",
			Code: "sudo curl -fsSL" + t.CurlAuth() + " -o /etc/apk/keys/stashyard-" + name + ".rsa.pub " +
				url + "/keys/stashyard-" + name + ".rsa.pub",
		})
	}
	// apk takes credentials from the repository URL.
	out = append(out,
		format.Snippet{
			Title: "Add the repository (with your branch and repository for v3.20 and main)",
			Code:  `echo "` + t.CredentialURL() + `/v3.20/main" | sudo tee -a /etc/apk/repositories` + "\nsudo apk update",
		},
		format.Snippet{Title: "Install a package", Code: "sudo apk add my-package"},
	)
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a package to a branch and repository",
			Code:  `curl -f -u "$USER:$API_KEY" -T my-package-1.0-r0.apk ` + url + "/v3.20/main/my-package-1.0-r0.apk",
		})
	}
	return out
}
