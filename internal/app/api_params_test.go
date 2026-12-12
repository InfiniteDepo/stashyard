// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"strings"
	"testing"
)

// TestAPIQueryParameters checks how list and lookup endpoints treat their query parameters: paging, filters,
// and a 400 for each malformed value rather than a 500 or a silent default.
func TestAPIQueryParameters(t *testing.T) {
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"files","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"more","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"all","format":"generic","kind":"virtual","virtual":{"members":["files","more"],"defaultDeploy":"files"}}`)
	for _, p := range []string{"a/1.txt", "a/2.txt", "b/3.txt"} {
		mustDo(t, 201, "PUT", a+"/generic/more/"+p, "content of "+p, admin)
	}

	// Artifact listing: a page of two, then the rest after it, under a prefix.
	var page struct {
		Artifacts []struct{ Path string }
		Next      string
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/more/artifacts?limit=2", "", admin).json(t, &page)
	if len(page.Artifacts) != 2 || page.Next == "" {
		t.Fatalf("first page = %+v", page)
	}
	after := page.Next
	page.Next = "" // omitted when there is no next page
	mustDo(t, 200, "GET", a+"/api/v1/repositories/more/artifacts?limit=2&after="+after, "", admin).json(t, &page)
	if len(page.Artifacts) != 1 || page.Artifacts[0].Path != "b/3.txt" || page.Next != "" {
		t.Errorf("second page = %+v", page)
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/more/artifacts?prefix=a/", "", admin).json(t, &page)
	if len(page.Artifacts) != 2 {
		t.Errorf("prefix a/ = %+v", page)
	}

	// The vulnerability check finds an artifact through a virtual repository's members.
	var decision map[string]any
	mustDo(t, 200, "GET", a+"/api/v1/repositories/all/vulnerabilities/check?path=b/3.txt", "", admin).json(t, &decision)
	mustDo(t, 404, "GET", a+"/api/v1/repositories/all/vulnerabilities/check?path=missing.txt", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/repositories/files/vulnerabilities/check?purl=pkg:npm/lodash@4.17.20", "", admin)

	// Since, before and the time filters on events, the trash, the runs and the key list.
	mustDo(t, 200, "GET", a+"/api/v1/vulnerabilities/events?since=2026-01-01T00:00:00Z&before=1000", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/repositories/more/trash?prefix=a/&after=0&limit=5", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/repositories/more/cleanup/runs?limit=5", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/admin/tokens?owner=admin&expiringWithin=30d&limit=10&q=x", "", admin)

	for _, u := range []string{
		"/api/v1/repositories/more/artifacts?limit=0",
		"/api/v1/repositories/more/artifacts?limit=1001",
		"/api/v1/repositories/more/artifacts?limit=x",
		"/api/v1/repositories/files/vulnerabilities/check",
		"/api/v1/repositories/files/vulnerabilities/check?purl=not-a-purl",
		"/api/v1/vulnerabilities/events?since=yesterday",
		"/api/v1/vulnerabilities/events?before=x",
		"/api/v1/repositories/more/trash?after=x",
		"/api/v1/repositories/more/trash?limit=0",
		"/api/v1/repositories/more/cleanup/runs?limit=x",
		"/api/v1/admin/tokens?expiringWithin=soon",
		"/api/v1/admin/tokens?limit=0",
	} {
		if r := do(t, "GET", a+u, nil, admin); r.code != 400 {
			t.Errorf("GET %s = %d, want 400", u, r.code)
		}
	}
	if r := do(t, "GET", a+"/api/v1/repositories/nope/artifacts", strings.NewReader(""), admin); r.code != 404 {
		t.Errorf("unknown repository = %d, want 404", r.code)
	}
}
