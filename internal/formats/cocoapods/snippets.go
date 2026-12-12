// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"regexp"

	"github.com/infinitedepo/stashyard/internal/format"
)

var port = regexp.MustCompile(`:\d+$`)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	if !t.Repo.AnonymousRead {
		out = append(out, format.Snippet{
			Title: "Store your credentials in ~/.netrc (with an API key in place of $API_KEY)",
			Code: "printf 'machine " + port.ReplaceAllLiteralString(t.Host(), "") +
				` login %s password %s\n' "$USER" "$API_KEY" >> ~/.netrc` + "\nchmod 600 ~/.netrc",
		})
	}
	out = append(out, format.Snippet{
		Title: "Use the repository as the Podfile's source (in place of the CocoaPods trunk)",
		Code:  "source '" + t.URL + "/'\n\ntarget 'App' do\n  pod 'Alamofire', '~> 5.9'\nend",
	})
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a pod: a .tar.gz or .zip with its <Name>.podspec.json at the top",
			Code:  `curl -f -u "$USER:$API_KEY" -T MyPod-1.0.0.tar.gz ` + t.URL + "/pods/MyPod/1.0.0/MyPod-1.0.0.tar.gz",
		})
	}
	return out
}
