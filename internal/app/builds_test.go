// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"strings"
	"testing"
)

// TestBuilds records, closes and promotes a build through the API on two nodes, with the permissions each step
// needs (ADR 0017).
func TestBuilds(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"dev","format":"generic","kind":"local",
		"cleanup":{"default":{"action":"cleanup","maxSize":1,"allowDeleteLatest":true}}}`)
	createRepo(t, a, `{"name":"qa","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"prod","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"npm-prod","format":"npm","kind":"local"}`)
	for _, u := range []string{"ci", "qa-lead", "viewer"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"dev","repositories":["dev"],
		"grants":[{"user":"ci","actions":["read","deploy"]},{"user":"viewer","actions":["read"]},{"user":"qa-lead","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"qa","repositories":["qa"],
		"grants":[{"user":"qa-lead","actions":["read","deploy"]}]}`, admin)
	hdr := func(u string) map[string]string {
		return map[string]string{"Authorization": "Basic " + basic(u, userPW)}
	}
	ci, lead, viewer := hdr("ci"), hdr("qa-lead"), hdr("viewer")
	for _, p := range []string{"app/142/app.jar", "app/142/app.pom", "other.bin"} {
		mustDo(t, 201, "PUT", a+"/generic/dev/"+p, "content of "+p, ci)
	}
	jarDigest := "sha256:" + sum([]byte("content of app/142/app.jar"))

	// Recording needs deploy on each artifact, and the digests the CI job gives must match.
	mustDo(t, 403, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","artifacts":[{"repository":"dev","path":"app/142/app.jar"}]}`, viewer)
	mustDo(t, 401, "POST", a+"/api/v1/builds", `{"name":"app","number":"142"}`, nil)
	mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","artifacts":[{"repository":"dev","path":"app/142/app.pom","digest":"`+jarDigest+`"}]}`, ci)
	mustDo(t, 400, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","ciUrl":"file:///etc/passwd"}`, ci)
	var build struct {
		Name, Number, CreatedBy, Status string
		Closed                          bool
		Count                           int
		Artifacts                       []struct{ Repository, Path, Digest string }
		Dependencies                    []struct{ Path string }
		Promotions                      []struct{ Target, Status, Mode string }
	}
	mustDo(t, 201, "POST", b+"/api/v1/builds", `{"name":"app","number":"142","vcsRevision":"9fceb02",
		"vcsUrl":"https://git.example.org/example-org/example-repo","ciUrl":"https://ci.example.org/runs/142",
		"startedAt":"2026-12-13T10:00:00Z","properties":{"os":"linux"},
		"artifacts":[{"repository":"dev","path":"app/142/app.jar","digest":"`+jarDigest+`"}],
		"dependencies":[{"repository":"maven-central","path":"org/example/dep/1.0/dep-1.0.jar","digest":"sha256:`+strings.Repeat("1", 64)+`"}]}`, ci).json(t, &build)
	if build.CreatedBy != "ci" || build.Closed || build.Count != 1 || len(build.Dependencies) != 1 {
		t.Fatalf("build = %+v", build)
	}
	mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"142"}`, ci)
	// Only the creator (or an admin) adds to and closes it.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/artifacts", `{"artifacts":[{"repository":"dev","path":"app/142/app.pom"}]}`, viewer)
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/142/artifacts", `{"artifacts":[{"repository":"dev","path":"app/142/app.pom"}]}`, ci).json(t, &build)
	if build.Count != 2 {
		t.Fatalf("after add: %+v", build)
	}
	mustDo(t, 409, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, admin)
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/close", "", viewer)
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/142/close", "", ci).json(t, &build)
	if !build.Closed {
		t.Fatal("not closed")
	}
	mustDo(t, 409, "POST", a+"/api/v1/builds/app/142/artifacts", `{"artifacts":[{"repository":"dev","path":"other.bin"}]}`, ci)

	// Readers of the repository see the build; others do not.
	mustDo(t, 200, "GET", b+"/api/v1/builds/app/142", "", viewer)
	mustDo(t, 401, "GET", b+"/api/v1/builds/app/142", "", nil)
	mustDo(t, 404, "GET", b+"/api/v1/builds/app/999", "", viewer)
	if r := mustDo(t, 200, "GET", a+"/api/v1/builds?name=app", "", viewer); !strings.Contains(string(r.body), `"142"`) {
		t.Errorf("list as viewer = %s", r.body)
	}
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"stranger","password":"`+userPW+`"}`, admin)
	if r := mustDo(t, 200, "GET", a+"/api/v1/builds", "", hdr("stranger")); strings.Contains(string(r.body), `"142"`) {
		t.Errorf("list as a stranger = %s", r.body)
	}
	mustDo(t, 403, "GET", a+"/api/v1/builds/app/142", "", hdr("stranger"))

	// Protected from cleanup and deletion.
	var pv struct{ Protected map[string]int }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/dev/cleanup/preview", "", admin).json(t, &pv)
	if pv.Protected["build"] != 2 {
		t.Errorf("preview = %+v", pv)
	}
	if r := mustDo(t, 409, "DELETE", a+"/generic/dev/app/142/app.jar", "", admin); !strings.Contains(string(r.body), "build") {
		t.Errorf("delete = %s", r.body)
	}

	// Promotion: deploy on the target (the viewer has none), the same format, a local repository.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, viewer)
	mustDo(t, 400, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"npm-prod","status":"staged"}`, admin)
	mustDo(t, 404, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"nowhere","status":"staged"}`, admin)
	var res struct {
		Created                  bool
		Copied, Moved, Unchanged int
	}
	mustDo(t, 201, "POST", b+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged","comment":"to QA"}`, lead).json(t, &res)
	if !res.Created || res.Copied != 2 {
		t.Fatalf("copy = %+v", res)
	}
	mustDo(t, 200, "GET", a+"/generic/qa/app/142/app.jar", "", lead)
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, lead).json(t, &res)
	if res.Created || res.Unchanged != 2 {
		t.Fatalf("copy again = %+v", res)
	}
	// A move needs delete on the sources too.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"released","mode":"move"}`, lead)
	mustDo(t, 201, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"prod","status":"released","mode":"move"}`, admin).json(t, &res)
	if res.Moved != 2 {
		t.Fatalf("move = %+v", res)
	}
	mustDo(t, 404, "GET", a+"/generic/dev/app/142/app.jar", "", admin)
	mustDo(t, 200, "GET", b+"/generic/prod/app/142/app.jar", "", admin)
	mustDo(t, 200, "GET", a+"/api/v1/builds/app/142", "", admin).json(t, &build)
	if build.Status != "released" || len(build.Promotions) != 2 || build.Artifacts[0].Repository != "prod" {
		t.Fatalf("after move = %+v", build)
	}
	// The viewer cannot read prod, so the moved build is no longer theirs to see.
	mustDo(t, 403, "GET", a+"/api/v1/builds/app/142", "", viewer)

	// Deleting needs manage on the artifacts, and lifts the protection.
	mustDo(t, 403, "DELETE", a+"/api/v1/builds/app/142", "", lead)
	mustDo(t, 204, "DELETE", a+"/api/v1/builds/app/142", "", admin)
	mustDo(t, 204, "DELETE", a+"/generic/prod/app/142/app.jar", "", admin)
	var audit struct {
		Entries []struct{ Action, Actor, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=build", "", admin).json(t, &audit)
	got := map[string]int{}
	for _, e := range audit.Entries {
		got[e.Action]++
	}
	if got["build.record"] != 1 || got["build.add"] != 1 || got["build.close"] != 1 || got["build.promote"] != 2 || got["build.delete"] != 1 {
		t.Errorf("audit = %+v", audit.Entries)
	}
}
