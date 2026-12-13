// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"encoding/json"
	"net/url"
	"slices"
	"strings"
	"testing"
)

// TestArtifactProperties covers artifact properties (requirements §7, the annotate action): only annotate (or
// manage) may set them, they show on the artifact and in search, they are audited, path-limited readers see only
// their paths, and new content drops them.
func TestArtifactProperties(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"props","format":"generic","kind":"local","local":{"allowOverwrite":true}}`)
	createRepo(t, a, `{"name":"props-all","format":"generic","kind":"virtual","virtual":{"members":["props"]}}`)
	for _, u := range []string{"tagger", "builder", "reader", "partial"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"props","repositories":["props","props-all"],"grants":[
		{"user":"tagger","actions":["annotate"]},
		{"user":"builder","actions":["deploy","delete"]},
		{"user":"reader","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"props-app","repositories":["props"],"paths":["app/**"],
		"grants":[{"user":"partial","actions":["read"]}]}`, admin)
	key := func(user string) map[string]string {
		var k struct{ Secret string }
		mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"k"}`, map[string]string{"Authorization": "Basic " + basic(user, userPW),
			"Content-Type": "application/json"}).json(t, &k)
		return bearerOf(k.Secret)
	}
	tagger, builder, reader, partial := key("tagger"), key("builder"), key("reader"), key("partial")

	mustDo(t, 201, "PUT", a+"/generic/props/app/1.0/app.jar", "jar one", builder)
	mustDo(t, 201, "PUT", a+"/generic/props/lib/1.0/lib.jar", "lib", builder)
	const app = "/api/v1/repositories/props/properties?path=app/1.0/app.jar"

	// Annotate is its own action: deploy and read do not grant it, and an anonymous caller must sign in.
	body := `{"properties":{"qa":"passed","build.number":"42"}}`
	mustDo(t, 403, "PUT", a+app, body, builder)
	mustDo(t, 403, "PUT", a+app, body, reader)
	mustDo(t, 401, "PUT", a+app, body, nil)
	mustDo(t, 200, "PUT", b+app, body, tagger)
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/props/properties?path=lib/1.0/lib.jar", `{"properties":{"qa":"failed"}}`, admin)

	// Bad input is refused; a virtual repository points to its member; a missing artifact is 404.
	for _, bad := range []string{`{"properties":{"bad key":"x"}}`, `{"properties":{"k":"line\nbreak"}}`,
		`{"properties":{"k":"` + strings.Repeat("v", 1025) + `"}}`, `{"set":{"k":"v"}}`, `{"properties":{},"extra":1}`} {
		mustDo(t, 400, "PUT", a+app, bad, tagger)
	}
	mustDo(t, 400, "PATCH", a+app, `{"properties":{"k":"v"}}`, tagger)
	mustDo(t, 400, "PUT", a+"/api/v1/repositories/props-all/properties?path=app/1.0/app.jar", body, tagger)
	mustDo(t, 404, "PUT", a+"/api/v1/repositories/props/properties?path=app/9.9/app.jar", body, tagger)
	many := map[string]string{}
	for i := range 65 {
		many["k"+strings.Repeat("x", i)] = "v"
	}
	mustDo(t, 400, "PUT", a+app, mustJSON(t, map[string]any{"properties": many}), tagger)

	// PATCH sets and removes some keys and keeps the others.
	var art struct {
		Path       string
		Properties map[string]string
	}
	mustDo(t, 200, "PATCH", a+app, `{"set":{"env":"prod"},"remove":["build.number"]}`, tagger).json(t, &art)
	if want := map[string]string{"qa": "passed", "env": "prod"}; !equalMaps(art.Properties, want) {
		t.Errorf("after PATCH = %v, want %v", art.Properties, want)
	}
	// Readers see them on the artifact, also through the virtual repository.
	for _, u := range []string{"/api/v1/repositories/props/artifact?path=app/1.0/app.jar",
		"/api/v1/repositories/props-all/artifact?path=app/1.0/app.jar"} {
		art.Properties = nil
		mustDo(t, 200, "GET", b+u, "", reader).json(t, &art)
		if art.Properties["env"] != "prod" {
			t.Errorf("%s: properties = %v", u, art.Properties)
		}
	}

	// Search by property, with or without a value, alone or with q.
	search := func(hdr map[string]string, q string) []string {
		var res struct{ Results []struct{ Path string } }
		mustDo(t, 200, "GET", a+"/api/v1/search?"+q, "", hdr).json(t, &res)
		var out []string
		for _, h := range res.Results {
			out = append(out, h.Path)
		}
		slices.Sort(out)
		return out
	}
	for q, want := range map[string][]string{
		"property=qa":                          {"app/1.0/app.jar", "lib/1.0/lib.jar"},
		"property=qa%3Dpassed":                 {"app/1.0/app.jar"},
		"property=qa&property=env%3Dprod":      {"app/1.0/app.jar"},
		"property=qa%3Dfailed&q=app":           nil,
		"q=lib&property=qa":                    {"lib/1.0/lib.jar"},
		"property=" + url.QueryEscape("nope"):  nil,
		"property=qa&repository=props-missing": nil,
	} {
		if got := search(reader, q); !slices.Equal(got, want) {
			t.Errorf("search %s = %v, want %v", q, got, want)
		}
	}
	// A reader limited to app/** finds and lists only that path.
	if got := search(partial, "property=qa"); !slices.Equal(got, []string{"app/1.0/app.jar"}) {
		t.Errorf("path-limited search = %v", got)
	}
	var list struct {
		Items []struct {
			Path       string
			Properties map[string]string
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/props/properties", "", partial).json(t, &list)
	if len(list.Items) != 1 || list.Items[0].Path != "app/1.0/app.jar" {
		t.Errorf("path-limited list = %+v", list.Items)
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/props/properties", "", reader).json(t, &list)
	if len(list.Items) != 2 {
		t.Errorf("list = %+v", list.Items)
	}
	// Paging one entry at a time reveals nothing outside app/**, not even in the cursor: a-secret/ sorts before app/
	// and lib/ after it.
	mustDo(t, 201, "PUT", a+"/generic/props/a-secret/key.txt", "s", builder)
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/props/properties?path=a-secret/key.txt", `{"properties":{"qa":"x"}}`, admin)
	for after, pages := "", 0; pages < 5; pages++ {
		r := mustDo(t, 200, "GET", a+"/api/v1/repositories/props/properties?limit=1&after="+url.QueryEscape(after), "", partial)
		if strings.Contains(string(r.body), "a-secret") || strings.Contains(string(r.body), "lib/") {
			t.Fatalf("path-limited page leaks: %s", r.body)
		}
		var page struct {
			Items []struct{ Path string }
			Next  string
		}
		r.json(t, &page)
		if page.Next == "" {
			break
		}
		after = page.Next
	}
	mustDo(t, 400, "GET", a+"/api/v1/search?property=bad%20key", "", reader)
	mustDo(t, 400, "GET", a+"/api/v1/search?q=a", "", reader)

	// Every change is audited with what changed; a PUT that changes nothing is not.
	mustDo(t, 200, "PUT", a+app, `{"properties":{"qa":"passed","env":"prod"}}`, tagger)
	var entries struct {
		Entries []struct {
			Actor, Action, Target string
			Details               map[string]any
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=artifact.properties&target=props/app/", "", admin).json(t, &entries)
	log := entries.Entries
	if len(log) != 2 || log[0].Actor != "tagger" || log[0].Target != "props/app/1.0/app.jar" {
		t.Fatalf("audit = %+v", log)
	}
	if set, _ := log[0].Details["set"].(map[string]any); set["env"] != "prod" {
		t.Errorf("audit details = %v", log[0].Details)
	}
	if removed, _ := log[0].Details["removed"].([]any); len(removed) != 1 || removed[0] != "build.number" {
		t.Errorf("audit details = %v", log[0].Details)
	}

	// Uploading the same bytes keeps the properties; new content drops them.
	mustDo(t, 201, "PUT", a+"/generic/props/app/1.0/app.jar", "jar one", builder)
	mustDo(t, 200, "GET", a+"/api/v1/repositories/props/artifact?path=app/1.0/app.jar", "", reader).json(t, &art)
	if art.Properties["qa"] != "passed" {
		t.Errorf("same content dropped properties: %v", art.Properties)
	}
	mustDo(t, 201, "PUT", a+"/generic/props/app/1.0/app.jar", "jar two", builder)
	art.Properties = nil
	mustDo(t, 200, "GET", a+"/api/v1/repositories/props/artifact?path=app/1.0/app.jar", "", reader).json(t, &art)
	if len(art.Properties) != 0 {
		t.Errorf("new content kept properties: %v", art.Properties)
	}
}

func equalMaps(a, b map[string]string) bool {
	if len(a) != len(b) {
		return false
	}
	for k, v := range a {
		if w, ok := b[k]; !ok || w != v {
			return false
		}
	}
	return true
}

func mustJSON(t *testing.T, v any) string {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
