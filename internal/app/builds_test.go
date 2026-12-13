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
	createRepo(t, a, `{"name":"staging","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"mine","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"npm-prod","format":"npm","kind":"local"}`)
	for _, u := range []string{"ci", "ci2", "qa-lead", "viewer", "auditor", "hotfix", "mallory"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"dev","repositories":["dev"],
		"grants":[{"user":"ci","actions":["read","deploy"]},{"user":"ci2","actions":["read","deploy"]},
		          {"user":"viewer","actions":["read"]},{"user":"qa-lead","actions":["read"]},
		          {"user":"hotfix","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"qa","repositories":["qa"],
		"grants":[{"user":"qa-lead","actions":["read","deploy"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"qa-hotfix","repositories":["qa"],"paths":["hotfix/**"],
		"grants":[{"user":"hotfix","actions":["read","deploy"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"mine","repositories":["mine"],
		"grants":[{"user":"mallory","actions":["read","deploy","delete"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"prod","repositories":["prod"],
		"grants":[{"user":"auditor","actions":["read"]}]}`, admin)
	hdr := func(u string) map[string]string {
		return map[string]string{"Authorization": "Basic " + basic(u, userPW)}
	}
	ci, ci2, lead, viewer, auditor := hdr("ci"), hdr("ci2"), hdr("qa-lead"), hdr("viewer"), hdr("auditor")
	for _, p := range []string{"app/142/app.jar", "app/142/app.pom", "other.bin"} {
		mustDo(t, 201, "PUT", a+"/generic/dev/"+p, "content of "+p, ci)
	}
	jarDigest := "sha256:" + sum([]byte("content of app/142/app.jar"))

	// Recording needs deploy on each artifact, and the digests the CI job gives must match.
	mustDo(t, 403, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","artifacts":[{"repository":"dev","path":"app/142/app.jar"}]}`, viewer)
	mustDo(t, 401, "POST", a+"/api/v1/builds", `{"name":"app","number":"142"}`, nil)
	mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","artifacts":[{"repository":"dev","path":"app/142/app.pom","digest":"`+jarDigest+`"}]}`, ci)
	jar := `"artifacts":[{"repository":"dev","path":"app/142/app.jar"}]`
	mustDo(t, 400, "POST", a+"/api/v1/builds", `{"name":"app","number":"142","ciUrl":"file:///etc/passwd",`+jar+`}`, ci)
	// Text fields are plain text, and the links are http(s) links.
	for _, bad := range []string{`"vcsUrl":"javascript:alert(1)"`, `"vcsUrl":"git@git.example.org:example-org/example-repo.git"`,
		`"vcsRevision":"9fc\u0000eb02"`, `"properties":{"os":"lin\u0000ux"}`, `"properties":{"o\u001bs":"linux"}`,
		`"dependencies":[{"repository":"central","path":"a\u0000b.jar","digest":"sha256:` + strings.Repeat("1", 64) + `"}]`} {
		mustDo(t, 400, "POST", a+"/api/v1/builds", `{"name":"app","number":"142",`+bad+`,`+jar+`}`, ci)
	}
	// A build names an artifact it produced, so a build number cannot be taken without deploying anything.
	mustDo(t, 400, "POST", a+"/api/v1/builds", `{"name":"app","number":"142"}`, ci)
	var build struct {
		Name, Number, CreatedBy string
		Statuses                map[string]string
		Closed                  bool
		Count                   int
		Artifacts               []struct{ Repository, Path, Digest string }
		Dependencies            []struct{ Path string }
		Promotions              []struct{ Target, Status, Mode string }
	}
	mustDo(t, 201, "POST", b+"/api/v1/builds", `{"name":"app","number":"142","vcsRevision":"9fceb02",
		"vcsUrl":"https://git.example.org/example-org/example-repo","ciUrl":"https://ci.example.org/runs/142",
		"startedAt":"2026-12-13T10:00:00Z","properties":{"os":"linux"},
		"artifacts":[{"repository":"dev","path":"app/142/app.jar","digest":"`+jarDigest+`"}],
		"dependencies":[{"repository":"maven-central","path":"org/example/dep/1.0/dep-1.0.jar","digest":"sha256:`+strings.Repeat("1", 64)+`"}]}`, ci).json(t, &build)
	if build.CreatedBy != "ci" || build.Closed || build.Count != 1 || len(build.Dependencies) != 1 {
		t.Fatalf("build = %+v", build)
	}
	mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"142",`+jar+`}`, ci)
	// The creator, an admin, or whoever may deploy every artifact it holds (another job of the same pipeline) adds
	// to and closes it; a reader may not.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/artifacts", `{"artifacts":[{"repository":"dev","path":"app/142/app.pom"}]}`, viewer)
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/142/artifacts", `{"artifacts":[{"repository":"dev","path":"app/142/app.pom"}]}`, ci2).json(t, &build)
	if build.Count != 2 {
		t.Fatalf("after add: %+v", build)
	}
	mustDo(t, 409, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, admin)
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/close", "", viewer)
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/142/close", "", ci2).json(t, &build)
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
	// Pages hold the builds the caller may read, newest first, skipping the others.
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"lib","number":"1","artifacts":[{"repository":"dev","path":"other.bin"}]}`, ci)
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"hidden","number":"1"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"lib","number":"2","artifacts":[{"repository":"dev","path":"other.bin"}]}`, ci)
	var seen []string
	for next, pages := "", 0; pages == 0 || next != ""; pages++ {
		var page struct {
			Builds []struct{ Name, Number string }
			Next   string
		}
		mustDo(t, 200, "GET", a+"/api/v1/builds?limit=1&before="+next, "", viewer).json(t, &page)
		if len(page.Builds) != 1 && page.Next != "" {
			t.Fatalf("page %d = %+v", pages, page)
		}
		for _, b := range page.Builds {
			seen = append(seen, b.Name+"/"+b.Number)
		}
		next = page.Next
		if pages > 10 {
			t.Fatal("no end to the pages")
		}
	}
	if strings.Join(seen, " ") != "lib/2 lib/1 app/142" {
		t.Errorf("pages = %v", seen)
	}

	// Protected from cleanup and deletion.
	var pv struct{ Protected map[string]int }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/dev/cleanup/preview", "", admin).json(t, &pv)
	if pv.Protected["build"] != 3 {
		t.Errorf("preview = %+v", pv)
	}
	if r := mustDo(t, 409, "DELETE", a+"/generic/dev/app/142/app.jar", "", admin); !strings.Contains(string(r.body), "build") {
		t.Errorf("delete = %s", r.body)
	}

	// Promotion: deploy on the target (the viewer has none), the same format, a local repository.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, viewer)
	// Deploy on some paths of the target is not enough: it takes deploy on the artifacts' paths there.
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged"}`, hdr("hotfix"))
	if r := mustDo(t, 400, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"npm-prod","status":"staged"}`, admin); !strings.Contains(string(r.body), "promotion supports generic") {
		t.Errorf("promote to npm = %s", r.body)
	}
	mustDo(t, 400, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"qa","status":"staged","comment":"a\u0000b"}`, lead)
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
	// Statuses are per target, and a caller sees only the targets they may read.
	mustDo(t, 201, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"staging","status":"approved"}`, admin)
	mustDo(t, 200, "GET", a+"/api/v1/builds/app/142", "", admin).json(t, &build)
	if build.Statuses["qa"] != "staged" || build.Statuses["staging"] != "approved" || len(build.Promotions) != 2 {
		t.Fatalf("as admin = %+v", build)
	}
	build.Statuses = nil // json fills a map it is given
	mustDo(t, 200, "GET", a+"/api/v1/builds/app/142", "", lead).json(t, &build)
	if len(build.Statuses) != 1 || build.Statuses["qa"] != "staged" || len(build.Promotions) != 1 {
		t.Fatalf("as qa-lead = %+v", build)
	}
	if r := mustDo(t, 200, "GET", a+"/api/v1/builds?name=app", "", lead); strings.Contains(string(r.body), "staging") {
		t.Errorf("list as qa-lead = %s", r.body)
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
	if build.Statuses["prod"] != "released" || build.Statuses["qa"] != "staged" || len(build.Promotions) != 3 ||
		build.Artifacts[0].Repository != "prod" {
		t.Fatalf("after move = %+v", build)
	}
	// Promoting needs deploy on the target even where the artifacts already are.
	mustDo(t, 200, "GET", a+"/api/v1/builds/app/142", "", auditor)
	mustDo(t, 403, "POST", a+"/api/v1/builds/app/142/promote", `{"target":"prod","status":"certified"}`, auditor)
	// The viewer cannot read prod, so the moved build is no longer theirs to see.
	mustDo(t, 403, "GET", a+"/api/v1/builds/app/142", "", viewer)

	// Recording cannot take a build away: mallory, who may deploy only to her own repository, records the number
	// of CI's open build. She is refused with who holds it, and CI's build, its artifacts and their pins stay.
	mallory := hdr("mallory")
	mustDo(t, 201, "PUT", a+"/generic/dev/app/143/app.bin", "app 143", ci)
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"143","artifacts":[{"repository":"dev","path":"app/143/app.bin"}]}`, ci)
	mustDo(t, 201, "PUT", a+"/generic/mine/m.bin", "squat", mallory)
	if r := mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"143","close":true,"artifacts":[{"repository":"mine","path":"m.bin"}]}`, mallory); !strings.Contains(string(r.body), "recorded by ci and still open; use another number, or ask ci") {
		t.Errorf("record over another's open build = %s", r.body)
	}
	mustDo(t, 200, "GET", a+"/api/v1/builds/app/143", "", ci).json(t, &build)
	if build.CreatedBy != "ci" || build.Closed || build.Count != 1 || build.Artifacts[0].Repository != "dev" ||
		build.Artifacts[0].Path != "app/143/app.bin" {
		t.Fatalf("CI's build after mallory's record = %+v", build)
	}
	if r := mustDo(t, 409, "DELETE", a+"/generic/dev/app/143/app.bin", "", admin); !strings.Contains(string(r.body), "build") {
		t.Errorf("delete of CI's pinned artifact = %s", r.body)
	}
	mustDo(t, 204, "DELETE", a+"/generic/mine/m.bin", "", mallory) // her refused record pinned nothing
	// Nor is a closed build replaced; the refusal names who holds it and what to do.
	mustDo(t, 200, "POST", a+"/api/v1/builds/app/143/close", "", ci)
	mustDo(t, 201, "PUT", a+"/generic/mine/m.bin", "squat", mallory)
	if r := mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"143","artifacts":[{"repository":"mine","path":"m.bin"}]}`, mallory); !strings.Contains(string(r.body), "recorded by ci and closed; use another number") {
		t.Errorf("record over a closed build = %s", r.body)
	}
	// Someone who may change an open build is told to add to it.
	mustDo(t, 201, "POST", a+"/api/v1/builds", `{"name":"app","number":"8","artifacts":[{"repository":"dev","path":"other.bin"}]}`, ci)
	if r := mustDo(t, 409, "POST", a+"/api/v1/builds", `{"name":"app","number":"8","artifacts":[{"repository":"dev","path":"app/142/app.pom"}]}`, ci2); !strings.Contains(string(r.body), "recorded by ci and still open; add to it") {
		t.Errorf("record over a build of the same repositories = %s", r.body)
	}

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
	if got["build.record"] != 6 || got["build.add"] != 1 || got["build.close"] != 2 || got["build.promote"] != 3 || got["build.delete"] != 1 {
		t.Errorf("audit = %+v", audit.Entries)
	}
}
