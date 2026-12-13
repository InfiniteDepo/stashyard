// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{
		{
			Title: "Use it as the module proxy (checksums are verified through it too)",
			Code:  "go env -w GOPROXY=" + t.URL + "\ngo env -w GONOSUMDB=example.org/private/*",
		},
		{
			Title: "Credentials (~/.netrc; the go command sends them over https only)",
			Code:  "machine " + t.Hostname() + " login $USER password $API_KEY",
		},
	}
	if t.Repo.Kind == repo.Local {
		out = append(out, format.Snippet{
			Title: "Upload a module zip (built with golang.org/x/mod/zip)",
			Code:  `curl -f -u "$USER:$API_KEY" -T module.zip ` + t.URL + "/example.org/private/mod/@v/v1.0.0.zip",
		})
	}
	return out
}
