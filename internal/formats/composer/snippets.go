// SPDX-License-Identifier: Apache-2.0

package composer

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	use := "{\n  \"repositories\": [\n    {\"type\": \"composer\", \"url\": \"" + t.URL + "\"},\n    {\"packagist.org\": false}\n  ]"
	if t.Insecure() {
		use += ",\n  \"config\": {\"secure-http\": false}\n}" // Composer refuses plain http unless told.
	} else {
		use += "\n}"
	}
	out := []format.Snippet{{
		Title: "Use the repository in composer.json (and turn Packagist off, so every package comes through it)",
		Code:  use,
	}}
	if !t.Repo.AnonymousRead {
		out = append(out, format.Snippet{
			Title: "Log in (write your user name and API key in place of $USER and $API_KEY)",
			Code:  "composer config --global http-basic." + t.Host() + ` "$USER" "$API_KEY"`,
		})
	}
	out = append(out,
		format.Snippet{Title: "Install a package", Code: "composer require vendor/my-package"},
		format.Snippet{Title: "Check installed packages for advisories", Code: "composer audit"},
	)
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a package (a zip with its composer.json; give ?version= if composer.json has none)",
			Code:  `curl -f -u "$USER:$API_KEY" -T my-package-1.0.0.zip ` + t.URL + "/my-package-1.0.0.zip",
		})
	}
	return out
}
