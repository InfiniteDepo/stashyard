// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	url := t.URL
	// A remote passes the upstream's signatures through: use the upstream's keyring (Debian's here).
	signedBy := "/etc/apt/keyrings/stashyard.gpg"
	if t.Remote() {
		signedBy = "/usr/share/keyrings/debian-archive-keyring.gpg"
	} else {
		out = append(out, format.Snippet{
			Title: "Trust the repository's signing key",
			Code:  "sudo curl -fsSL" + t.CurlAuth() + " -o /etc/apt/keyrings/stashyard.gpg " + url + "/key.gpg",
		})
	}
	// apt sends credentials over https to a bare host, and over plain http only to a machine written with http://.
	machine := strings.TrimPrefix(url, "https://")
	lines := []string{
		`echo "deb [signed-by=` + signedBy + "] " + url + ` bookworm main" | sudo tee /etc/apt/sources.list.d/stashyard.list`,
	}
	if !t.Repo.AnonymousRead {
		lines = append(lines,
			`printf "machine `+machine+`/\nlogin %s\npassword %s\n" "$USER" "$API_KEY" | sudo tee /etc/apt/auth.conf.d/stashyard.conf`)
	}
	lines = append(lines, "sudo apt-get update")
	out = append(out,
		format.Snippet{
			Title: "Add the repository (with your distribution and components for bookworm and main)",
			Code:  strings.Join(lines, "\n"),
		},
		format.Snippet{Title: "Install a package", Code: "sudo apt-get install my-package"},
	)
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a package to a distribution and component",
			Code:  `curl -f -u "$USER:$API_KEY" -T my-package_1.0_amd64.deb ` + url + "/upload/bookworm/main/my-package_1.0_amd64.deb",
		})
	}
	return out
}
