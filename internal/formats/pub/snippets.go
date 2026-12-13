// SPDX-License-Identifier: Apache-2.0

package pub

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	if !t.Repo.AnonymousRead || !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Add an API key for the repository (dart pub reads it from standard input)",
			Code:  `echo "$API_KEY" | dart pub token add ` + t.URL,
		})
	}
	out = append(out, format.Snippet{
		Title: "Resolve every hosted package through the repository (in place of pub.dev)",
		Code:  "export PUB_HOSTED_URL=" + t.URL + "\ndart pub get",
	})
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Publish a package: name the repository in its pubspec.yaml, then publish",
			Code:  "publish_to: " + t.URL + "\n\ndart pub publish",
		})
	}
	return out
}
