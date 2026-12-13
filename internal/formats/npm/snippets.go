// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	registry := t.URL + "/"
	authLine := "//" + strings.TrimPrefix(strings.TrimPrefix(registry, "https://"), "http://") + ":_authToken=${STASHYARD_API_KEY}"
	out := []format.Snippet{
		{Title: "Use it for every package (.npmrc)", Code: "registry=" + registry + "\n" + authLine + "\n"},
		{Title: "Or only for one scope (.npmrc)", Code: "@example-org:registry=" + registry + "\n" + authLine + "\n"},
		{Title: "Install packages", Code: "npm install"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{Title: "Publish a package", Code: "npm publish --registry " + registry})
	}
	return out
}
