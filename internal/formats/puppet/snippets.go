// SPDX-License-Identifier: Apache-2.0

package puppet

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	install := "puppet config set module_repository " + t.URL + " --section main"
	r10k := "# r10k.yaml\nforge:\n  baseurl: '" + t.URL + "'"
	if !t.Repo.AnonymousRead {
		install += "\npuppet config set forge_authorization 'Bearer <your API key>' --section main"
		r10k += "\n  authorization_token: 'Bearer <your API key>'"
	}
	out := []format.Snippet{
		{Title: "Point puppet module install at the repository", Code: install},
		{Title: "Install a module", Code: "puppet module install puppetlabs-stdlib"},
		{Title: "Point r10k at the repository (r10k.yaml), then deploy a Puppetfile", Code: r10k +
			"\n\n# Puppetfile\nmod 'puppetlabs-stdlib', '9.6.0'"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Build and publish a module",
			Code:  "pdk build\ncurl -f -u \"$USER:$API_KEY\" -F file=@pkg/my_org-my_module-1.0.0.tar.gz " + t.URL + "/v3/releases",
		})
	}
	return out
}
