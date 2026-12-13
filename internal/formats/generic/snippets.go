// SPDX-License-Identifier: Apache-2.0

package generic

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{{Title: "Download a file", Code: "curl -fLO" + t.CurlAuth() + " " + t.URL + "/path/to/file.tgz"}}
	if !t.Remote() {
		out = append(out,
			format.Snippet{
				Title: "Upload a file",
				Code:  `curl -f -u "$USER:$API_KEY" -T file.tgz ` + t.URL + "/path/to/file.tgz",
			},
			format.Snippet{
				Title: "Upload with a checksum the server verifies",
				Code: `curl -f -u "$USER:$API_KEY" -T app-1.2.0.tgz \` + "\n" +
					`  -H "X-Checksum-Sha256: $(sha256sum app-1.2.0.tgz | cut -d' ' -f1)" \` + "\n" +
					"  " + t.URL + "/app/1.2.0/app-1.2.0.tgz",
			},
		)
	}
	return out
}
