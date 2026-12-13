// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"net/url"
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	out := []format.Snippet{{
		Title: "Point a Git repository's large files at the repository",
		Code:  "git config -f .lfsconfig lfs.url " + t.URL + "\ngit add .lfsconfig",
	}}
	if u, err := url.Parse(t.URL); err == nil && !t.Repo.AnonymousRead {
		// git lfs asks git's credential helper; store the key as the password for the server's host.
		host := u.Host
		if p := u.Port(); (u.Scheme == "https" && p == "443") || (u.Scheme == "http" && p == "80") {
			host = strings.TrimSuffix(host, ":"+p) // as git and browsers write it, without the default port
		}
		cred := `protocol=` + u.Scheme + `\nhost=` + host + `\nusername=%s\npassword=%s\n\n`
		out = append(out, format.Snippet{
			Title: "Give git lfs your API key (as the password, with any user name)",
			Code:  "git config --global credential.helper store\nprintf '" + cred + `' "$USER" "$API_KEY" | git credential approve`,
		})
	}
	if t.Remote() {
		out = append(out, format.Snippet{Title: "Fetch the objects of a checkout", Code: "git lfs pull"})
	} else {
		out = append(out, format.Snippet{
			Title: "Track, push and lock large files",
			Code:  "git lfs track \"*.bin\"\ngit push\ngit lfs lock model.bin",
		})
	}
	return out
}
