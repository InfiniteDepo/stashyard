// SPDX-License-Identifier: Apache-2.0

package vagrant

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	env := "export VAGRANT_SERVER_URL=" + t.URL
	if !t.Repo.AnonymousRead {
		env += "\nexport VAGRANT_CLOUD_TOKEN=<your API key>"
	}
	out := []format.Snippet{
		{Title: "Point vagrant at the repository", Code: env},
		{Title: "Add a box", Code: "vagrant box add generic/alpine318 --provider virtualbox"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Publish a box",
			Code:  "vagrant cloud publish my-org/my-box 1.0.0 virtualbox my-box.box --architecture amd64 --release --force",
		})
	}
	return out
}
