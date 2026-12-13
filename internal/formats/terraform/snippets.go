// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"regexp"

	"github.com/infinitedepo/stashyard/internal/format"
)

var port = regexp.MustCompile(`:\d+$`)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	// Terraform reaches registries and mirrors over https only, by host name: the module address names the host.
	host, url := t.Host(), t.URL
	var out []format.Snippet
	if !t.Repo.AnonymousRead {
		out = append(out,
			format.Snippet{
				Title: "Log in for registry and mirror requests: in ~/.terraformrc (write your API key in place of $API_KEY)",
				Code:  `credentials "` + host + "\" {\n  token = \"$API_KEY\"\n}",
			},
			format.Snippet{
				Title: "Module archives are downloaded with ~/.netrc",
				// Terraform looks the machine up by the host with its port, if the URL has one.
				Code: "machine " + host + " login $USER password $API_KEY",
			},
		)
	}
	out = append(out,
		format.Snippet{
			Title: "Use a module (its address is <host>/<repository>__<namespace>/<name>/<system>)",
			Code:  "module \"app\" {\n  source  = \"" + host + "/" + t.Repo.Name + "__example-org/app/aws\"\n  version = \"1.0.0\"\n}",
		},
		format.Snippet{
			Title: "Install every provider through the repository: in ~/.terraformrc (Terraform 1.17 or later)",
			Code:  "provider_installation {\n  network_mirror {\n    url = \"" + url + "/providers/\"\n  }\n}",
		},
	)
	if !t.Remote() {
		out = append(out,
			format.Snippet{
				Title: "Upload a module (a .tar.gz or .zip of its files)",
				Code:  `curl -f -u "$USER:$API_KEY" -T app.tar.gz ` + url + "/modules/example-org/app/aws/1.0.0.tar.gz",
			},
			format.Snippet{
				Title: "Upload a provider build (named as Terraform names its archives)",
				Code: `curl -f -u "$USER:$API_KEY" -T terraform-provider-widget_1.0.0_linux_amd64.zip \` + "\n" +
					"  " + url + "/providers/" + port.ReplaceAllLiteralString(host, "") +
					"/example-org/widget/terraform-provider-widget_1.0.0_linux_amd64.zip",
			},
		)
	}
	return out
}
