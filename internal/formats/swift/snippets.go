// SPDX-License-Identifier: Apache-2.0

package swift

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	if !t.Repo.AnonymousRead || !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Log in with an API key (SwiftPM keeps it in ~/.netrc; the registry must be reached over https)",
			// Without a keychain (Linux) login asks before it writes ~/.netrc, and saves nothing unanswered.
			Code: "swift package-registry login " + t.URL + ` --token "$API_KEY" --no-confirm`,
		})
	}
	out = append(out, format.Snippet{
		Title: "Use the repository as the registry, and depend on packages by their identifier",
		Code:  "swift package-registry set " + t.URL + "\n\n.package(id: \"apple.swift-collections\", from: \"1.1.0\")",
	})
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Publish a release from the package's directory",
			Code:  "swift package-registry publish mona.LinkedList 1.0.0 --url " + t.URL,
		})
	}
	return out
}
