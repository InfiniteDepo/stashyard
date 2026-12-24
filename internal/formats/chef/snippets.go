// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	berksfile := "source \"" + t.URL + "\"\n\ncookbook \"apt\""
	install := "berks install"
	site := t.URL
	if !t.Repo.AnonymousRead {
		// Berkshelf sends an artifactory source's api_key as X-JFrog-Art-Api, on every request.
		berksfile = "source({ artifactory: \"" + t.URL + "\" }, api_key: ENV[\"STASHYARD_API_KEY\"])\n\ncookbook \"apt\""
		install = "export STASHYARD_API_KEY=<your API key>\nberks install"
		if scheme, rest, ok := strings.Cut(t.URL, "://"); ok {
			site = scheme + "://<user>:<your API key>@" + rest
		}
	}
	out := []format.Snippet{
		{Title: "Point Berkshelf at the repository (Berksfile)", Code: berksfile},
		{Title: "Install the Berksfile's cookbooks", Code: install},
		{Title: "Search and show cookbooks with knife", Code: "knife supermarket search apt -m " + site +
			"\nknife supermarket show apt -m " + site},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Share a cookbook",
			Code: "tar -czf my_cookbook.tgz my_cookbook\ncurl -f -u \"$USER:$API_KEY\" -F tarball=@my_cookbook.tgz " +
				"-F 'cookbook={\"category\":\"Other\"}' " + t.URL + "/api/v1/cookbooks",
		})
	}
	return out
}
