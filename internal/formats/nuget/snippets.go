// SPDX-License-Identifier: Apache-2.0

package nuget

import "github.com/infinitedepo/stashyard/internal/format"

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	add := "dotnet nuget add source " + t.URL + "/v3/index.json --name stashyard \\\n" +
		`  --username "$USER" --password "$API_KEY" --store-password-in-clear-text`
	if t.Insecure() {
		add += " \\\n  --allow-insecure-connections" // NuGet refuses plain http sources unless told.
	}
	out := []format.Snippet{{Title: "Add it as a package source (nuget.config is written for you)", Code: add}}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Push a package (the API key goes in X-NuGet-ApiKey)",
			Code:  `dotnet nuget push MyLib.1.0.0.nupkg --source stashyard --api-key "$API_KEY"`,
		})
	}
	return out
}
