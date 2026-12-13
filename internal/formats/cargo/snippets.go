// SPDX-License-Identifier: Apache-2.0

package cargo

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{
		{
			Title: "~/.cargo/config.toml (the replacement sends crates.io dependencies through it too)",
			Code: "[registries.stashyard]\n" +
				`index = "sparse+` + t.URL + `/index/"` + "\n" +
				"\n" +
				"[registry]\n" +
				`global-credential-providers = ["cargo:token"]` + "\n" +
				"\n" +
				"[source.crates-io]\n" +
				`replace-with = "stashyard"`,
		},
		{Title: "Log in (an API key is the token)", Code: `echo "$API_KEY" | cargo login --registry stashyard`},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: `Publish (with publish = ["stashyard"] in Cargo.toml)`,
			Code:  "cargo publish --registry stashyard",
		})
	}
	return out
}
