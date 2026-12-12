// SPDX-License-Identifier: Apache-2.0

package ansible

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	cfg := "[galaxy]\nserver_list = stashyard\n\n[galaxy_server.stashyard]\nurl = " + t.URL + "/"
	if !t.Repo.AnonymousRead {
		cfg += "\ntoken = <your API key>"
	}
	out := []format.Snippet{
		{Title: "Point ansible-galaxy at the repository (ansible.cfg)", Code: cfg},
		{Title: "Install a collection", Code: "ansible-galaxy collection install community.general"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Build and publish a collection",
			Code:  "ansible-galaxy collection build\nansible-galaxy collection publish my_ns-my_collection-1.0.0.tar.gz",
		})
	}
	return out
}
