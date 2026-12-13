// SPDX-License-Identifier: Apache-2.0

package conan

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{{
		Title: "Add the repository as a Conan remote (and turn ConanCenter off, so every recipe comes through it)",
		Code:  "conan remote add stash " + t.URL + "\nconan remote disable conancenter",
	}}
	if !t.Repo.AnonymousRead {
		out = append(out, format.Snippet{
			Title: "Log in (with an API key in place of $API_KEY; a password is refused)",
			Code:  `conan remote login stash "$USER" -p "$API_KEY"`,
		})
	}
	out = append(out, format.Snippet{Title: "Install a package", Code: "conan install --requires=zlib/1.3.1 -r stash"})
	if !t.Remote() {
		out = append(out, format.Snippet{Title: "Upload a recipe and its binaries", Code: `conan upload "hello/1.0" -r stash -c`})
	}
	return out
}
