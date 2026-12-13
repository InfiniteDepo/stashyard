// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	var out []format.Snippet
	url := t.URL
	// A remote passes the upstream's signature through: use the upstream's key (Rocky Linux's here).
	gpgkey, gpgcheck := "file:///etc/pki/rpm-gpg/stashyard.asc", "gpgcheck=0"
	if t.Remote() {
		gpgkey, gpgcheck = "file:///etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9", "gpgcheck=1"
	} else {
		out = append(out, format.Snippet{
			Title: "Trust the repository's signing key",
			Code:  "sudo curl -fsSL" + t.CurlAuth() + " -o /etc/pki/rpm-gpg/stashyard.asc " + url + "/repodata/repomd.xml.key",
		})
	}
	lines := []string{"[stashyard]", "name=Stashyard", "baseurl=" + url + "/"}
	if !t.Repo.AnonymousRead {
		lines = append(lines, "username=$USER", "password=$API_KEY")
	}
	lines = append(lines, gpgcheck, "repo_gpgcheck=1", "gpgkey="+gpgkey)
	out = append(out,
		format.Snippet{
			Title: "Add the repository (write your user name and API key in place of $USER and $API_KEY)",
			Code:  "sudo tee /etc/yum.repos.d/stashyard.repo <<'EOF'\n" + strings.Join(lines, "\n") + "\nEOF",
		},
		format.Snippet{Title: "Install a package", Code: "sudo dnf install my-package"},
	)
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Upload a package (into a directory, here el9)",
			Code:  `curl -f -u "$USER:$API_KEY" -T my-package-1.0-1.x86_64.rpm ` + url + "/el9/my-package-1.0-1.x86_64.rpm",
		})
	}
	return out
}
