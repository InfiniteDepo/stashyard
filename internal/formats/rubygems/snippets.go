// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"regexp"

	"github.com/infinitedepo/stashyard/internal/format"
)

var scheme = regexp.MustCompile(`^https?://`)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	url := t.URL
	// gem takes credentials from the source URL.
	source := url
	if s := scheme.FindString(url); s != "" {
		source = s + "$USER:$API_KEY@" + url[len(s):]
	}
	out := []format.Snippet{
		{Title: "Bundler: the Gemfile's source", Code: `source "` + url + `/"`},
		{
			Title: "Bundler: credentials (or BUNDLE_<HOST>__<PATH> in the environment)",
			Code:  "bundle config set --global " + url + `/ "$USER:$API_KEY"`,
		},
		{Title: "gem: use it as the only source", Code: "gem sources --clear-all --add " + source + "/"},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Push with gem (the API key is sent as is)",
			Code:  `GEM_HOST_API_KEY="$API_KEY" gem push --host ` + url + " my_gem-1.0.0.gem",
		})
	}
	return out
}
