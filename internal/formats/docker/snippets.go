// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"encoding/json"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// ClientURL is the repository's registry name: the server's host, then the repository name.
func (Format) ClientURL(rp *repo.Repository, origin string) string {
	return strings.TrimPrefix(strings.TrimPrefix(origin, "https://"), "http://") + "/" + rp.Name
}

var loopbackOrigin = regexp.MustCompile(`^http://(localhost|127\.0\.0\.1)(:|$)`)

// Snippets returns the Set me up snippets.
func (Format) Snippets(t format.SnippetTarget) []format.Snippet {
	url, host := t.URL, t.Host()
	// Docker Hub's official images live under library/ upstream; a remote of it maps short names too.
	image := "team/app:1.0"
	if t.Remote() {
		image = "library/alpine:3"
	}
	out := []format.Snippet{
		{Title: "Log in with your username and an API key", Code: "docker login " + host},
		{Title: "Pull an image", Code: "docker pull " + url + "/" + image},
	}
	if !t.Remote() {
		out = append(out, format.Snippet{
			Title: "Push an image",
			Code:  "docker tag app:1.0 " + url + "/team/app:1.0\ndocker push " + url + "/team/app:1.0",
		}, format.Snippet{
			Title: "Push and pull a Helm chart",
			Code: "helm registry login " + host + "\n" +
				"helm push mychart-0.1.0.tgz oci://" + url + "/charts\n" +
				"helm pull oci://" + url + "/charts/mychart --version 0.1.0",
		})
	}
	if strings.HasPrefix(t.Origin, "http://") && !loopbackOrigin.MatchString(t.Origin) {
		b, _ := json.MarshalIndent(map[string][]string{"insecure-registries": {host}}, "", "  ")
		out = append(out, format.Snippet{Title: "Allow this plain-HTTP registry (Docker daemon.json)", Code: string(b)})
	}
	return out
}
