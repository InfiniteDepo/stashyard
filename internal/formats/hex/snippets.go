// SPDX-License-Identifier: Apache-2.0

package hex

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets. A remote mirrors its upstream (clients keep the upstream's name and key);
// local and virtual repositories are added under their own name, with their own key.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	name := t.Repo.Name
	auth := ""
	if !t.Repo.AnonymousRead {
		auth = " --auth-key $API_KEY"
	}
	fetchKey := "curl -fsSL" + t.CurlAuth() + " -o " + name + ".pem " + t.URL + "/public_key"
	if t.Remote() {
		if t.Repo.AnonymousRead {
			return []format.Snippet{
				{Title: "Use the repository as the hex.pm mirror (mix and rebar3)", Code: "export HEX_MIRROR=" + t.URL + "\nmix deps.get"},
				{Title: "Or for hexpm only, in mix (keeps hex.pm's public key)", Code: "mix hex.repo set hexpm --url " + t.URL},
			}
		}
		// Hex 2.8 and later send credentials only to a trusted mirror (HEX_TRUSTED_MIRROR, not HEX_MIRROR), and
		// would first exchange the hexpm repository's key for an OAuth token at hex.pm unless told not to.
		return []format.Snippet{
			{Title: "Use the repository as the hex.pm mirror (mix, Hex 2.8 or later)", Code: "export HEX_TRUSTED_MIRROR=" + t.URL +
				"\nmix hex.repo set hexpm" + auth + " --no-oauth-exchange\nmix deps.get"},
			{Title: "Or for hexpm only, in mix (keeps hex.pm's public key)", Code: "mix hex.repo set hexpm --url " + t.URL + auth +
				" --no-oauth-exchange"},
		}
	}
	rebar := "{hex, [{repos, [#{name => <<\"" + name + "\">>,\n" +
		"                  repo_url => <<\"" + t.URL + "\">>,\n" +
		"                  repo_public_key => <<\"-----BEGIN PUBLIC KEY-----\\n...\\n-----END PUBLIC KEY-----\\n\">>"
	if !t.Repo.AnonymousRead {
		rebar += ",\n                  repo_key => <<\"<your API key>\">>"
	}
	rebar += "}]}]}."
	out := []format.Snippet{
		{Title: "Fetch the repository's public key", Code: fetchKey},
		{Title: "Add the repository to mix", Code: "mix hex.repo add " + name + " " + t.URL + " --public-key " + name + ".pem" + auth},
		{Title: "Depend on a package from it (mix.exs)", Code: "{:my_package, \"~> 1.0\", repo: \"" + name + "\"}"},
		{Title: "Add the repository to rebar3 (~/.config/rebar3/rebar.config)", Code: rebar},
	}
	out = append(out, format.Snippet{
		Title: "Publish a package with mix",
		Code:  "export HEX_API_URL=" + t.URL + "/api\nexport HEX_API_KEY=<your API key>\nmix hex.publish package --yes",
	})
	return out
}
