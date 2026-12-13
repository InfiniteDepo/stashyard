// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"net/http"
	"net/url"
	"strings"
	"testing"
)

// TestSnippetsAPI checks the Set me up snippets the portal shows: made by the repository's format, for the origin
// the caller names, and only for callers who may read the repository.
func TestSnippetsAPI(t *testing.T) {
	n := cluster(t, 1)[0]
	createRepo(t, n.url, `{"name":"images","format":"docker","kind":"local"}`)
	createRepo(t, n.url, `{"name":"js","format":"npm","kind":"remote","anonymousRead":true,
		"remote":{"url":"https://registry.npmjs.org"}}`)

	var out struct {
		URL      string `json:"url"`
		Snippets []struct{ Title, Code string }
	}
	r := do(t, "GET", n.url+"/api/v1/repositories/images/snippets?origin=HTTP://192.0.2.10:8080", nil, admin)
	if r.code != http.StatusOK {
		t.Fatalf("snippets = %d %s", r.code, r.body)
	}
	r.json(t, &out)
	if out.URL != "192.0.2.10:8080/images" || len(out.Snippets) == 0 || out.Snippets[0].Code != "docker login 192.0.2.10:8080" {
		t.Errorf("docker snippets = %+v", out)
	}
	if last := out.Snippets[len(out.Snippets)-1]; !strings.Contains(last.Code, `"insecure-registries"`) {
		t.Errorf("a plain-HTTP registry is not allowed in daemon.json: %+v", last)
	}

	// Anonymous callers read the snippets of repositories they may read.
	r = do(t, "GET", n.url+"/api/v1/repositories/js/snippets?origin=https://registry.example.org", nil, nil)
	if r.code != http.StatusOK {
		t.Fatalf("anonymous snippets = %d %s", r.code, r.body)
	}
	r.json(t, &out)
	if out.URL != "https://registry.example.org/npm/js" || strings.Contains(string(r.body), "npm publish") {
		t.Errorf("npm remote snippets = %s", r.body)
	}
	if r := do(t, "GET", n.url+"/api/v1/repositories/images/snippets?origin=https://registry.example.org", nil, nil); r.code != http.StatusUnauthorized {
		t.Errorf("anonymous snippets of a private repository = %d", r.code)
	}
	if r := do(t, "GET", n.url+"/api/v1/repositories/nope/snippets?origin=https://registry.example.org", nil, admin); r.code != http.StatusNotFound {
		t.Errorf("snippets of a missing repository = %d", r.code)
	}
	for _, origin := range []string{"", "registry.example.org", "ftp://registry.example.org", "https://registry.example.org/ui",
		"https://registry.example.org?x=1", "https://u:p@registry.example.org", "https://registry.example.org#x", "https://"} {
		r := do(t, "GET", n.url+"/api/v1/repositories/images/snippets?origin="+url.QueryEscape(origin), nil, admin)
		if r.code != http.StatusBadRequest {
			t.Errorf("origin %q = %d %s", origin, r.code, r.body)
		}
	}
}
