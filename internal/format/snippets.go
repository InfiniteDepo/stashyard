// SPDX-License-Identifier: Apache-2.0

package format

import (
	"strings"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// Snippet is a piece of client configuration shown on a repository's Set me up page. The registry client tests run
// them with the real clients (test/clients/snippets.sh).
type Snippet struct {
	Title string `json:"title"`
	Code  string `json:"code"`
}

// SnippetTarget is the repository snippets are made for, and where users reach it.
type SnippetTarget struct {
	Repo *repo.Repository
	// Origin is the server URL users reach, a scheme and host without a path: https://registry.example.org:8443.
	Origin string
	// URL is the address clients use for the repository (ClientURL).
	URL string
}

// Remote reports whether the repository is a remote one, which takes no uploads.
func (t SnippetTarget) Remote() bool { return t.Repo.Kind == repo.Remote }

// Host is Origin without its scheme: a host and any port.
func (t SnippetTarget) Host() string {
	return strings.TrimPrefix(strings.TrimPrefix(t.Origin, "https://"), "http://")
}

// Hostname is Host up to its first ":" or "/": the host without a port.
func (t SnippetTarget) Hostname() string {
	h := t.Host()
	if i := strings.IndexAny(h, ":/"); i >= 0 {
		return h[:i]
	}
	return h
}

// Insecure reports whether users reach the server over plain http.
func (t SnippetTarget) Insecure() bool { return strings.HasPrefix(t.Origin, "http:") }

// CurlAuth is the curl option that sends a user name and API key, or nothing if the repository allows anonymous
// reads.
func (t SnippetTarget) CurlAuth() string {
	if t.Repo.AnonymousRead {
		return ""
	}
	return ` -u "$USER:$API_KEY"`
}

// CredentialURL is URL with a user name and API key in it, for clients that take credentials from the URL only,
// or URL itself if the repository allows anonymous reads.
func (t SnippetTarget) CredentialURL() string {
	if t.Repo.AnonymousRead {
		return t.URL
	}
	return strings.Replace(t.URL, "://", "://$USER:$API_KEY@", 1)
}

// Snippeter is implemented by formats that show client configuration on a repository's Set me up page.
type Snippeter interface {
	Snippets(t SnippetTarget) []Snippet
}

// ClientURLer is implemented by formats whose clients address a repository by something other than
// <origin>/<format>/<name>, such as a registry name for container images.
type ClientURLer interface {
	ClientURL(rp *repo.Repository, origin string) string
}

// ClientURL returns the address clients use for rp; origin is the server URL users reach.
func ClientURL(rp *repo.Repository, origin string) string {
	mu.RLock()
	f := registry[rp.Format]
	mu.RUnlock()
	if c, ok := f.(ClientURLer); ok {
		return c.ClientURL(rp, origin)
	}
	return origin + "/" + rp.Format + "/" + rp.Name
}

// Snippets returns the Set me up snippets of rp, from its format; origin is the server URL users reach.
func Snippets(rp *repo.Repository, origin string) []Snippet {
	t := SnippetTarget{Repo: rp, Origin: origin, URL: ClientURL(rp, origin)}
	mu.RLock()
	f := registry[rp.Format]
	mu.RUnlock()
	if s, ok := f.(Snippeter); ok {
		return s.Snippets(t)
	}
	return []Snippet{{Title: "Repository URL", Code: t.URL}}
}
