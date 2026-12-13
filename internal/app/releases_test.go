// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"strings"
	"testing"
)

// TestVirtualReleases covers virtual repository releases (requirements §3.1): a release pins artifacts of the
// virtual repository's members, which are then protected from cleanup, deletion and overwrites until the release
// is deleted.
func TestVirtualReleases(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	ctx := context.Background()
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local","local":{"allowOverwrite":true},
		"cleanup":{"default":{"action":"cleanup","olderThan":"30d","allowDeleteLatest":true}}}`)
	createRepo(t, a, `{"name":"tools","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"inner","format":"generic","kind":"virtual","virtual":{"members":["tools"]}}`)
	createRepo(t, a, `{"name":"product","format":"generic","kind":"virtual","virtual":{"members":["libs","inner"]}}`)
	for _, p := range []string{"libs/app/1.0/app.jar", "libs/app/0.9/app.jar", "tools/cli/1.0/cli.tgz", "libs/cli/1.0/cli.tgz"} {
		mustDo(t, 201, "PUT", a+"/generic/"+p, "content of "+p, admin)
	}

	// Paths resolve through the members in order (libs first), unless a member is named, also inside a nested
	// virtual repository; each artifact is pinned to its digest.
	var rel struct {
		Name, Repository, CreatedBy string
		Count                       int
		Artifacts                   []struct{ Repository, Path, Digest string }
	}
	mustDo(t, 201, "POST", b+"/api/v1/repositories/product/releases", `{"name":"1.0","description":"product 1.0",
		"artifacts":[{"path":"app/1.0/app.jar"},{"path":"cli/1.0/cli.tgz","repository":"tools"}]}`, admin).json(t, &rel)
	if rel.Name != "1.0" || rel.Repository != "product" || rel.Count != 2 || rel.CreatedBy != "bootstrap" ||
		rel.Artifacts[0].Repository != "libs" || rel.Artifacts[1].Repository != "tools" ||
		rel.Artifacts[0].Digest != "sha256:"+sum([]byte("content of libs/app/1.0/app.jar")) {
		t.Fatalf("release = %+v", rel)
	}
	mustDo(t, 409, "POST", a+"/api/v1/repositories/product/releases", `{"name":"1.0","artifacts":[{"path":"app/0.9/app.jar"}]}`, admin)
	mustDo(t, 404, "POST", a+"/api/v1/repositories/product/releases", `{"name":"2.0","artifacts":[{"path":"nope"}]}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories/product/releases", `{"name":"2.0","artifacts":[{"path":"app/1.0/app.jar","repository":"elsewhere"}]}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories/product/releases", `{"name":"../x","artifacts":[{"path":"app/1.0/app.jar"}]}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories/product/releases", `{"name":"2.0","artifacts":[]}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories/libs/releases", `{"name":"2.0","artifacts":[{"path":"app/1.0/app.jar"}]}`, admin)
	var list struct{ Releases []struct{ Name string } }
	mustDo(t, 200, "GET", a+"/api/v1/repositories/product/releases", "", admin).json(t, &list)
	if len(list.Releases) != 1 || list.Releases[0].Name != "1.0" {
		t.Errorf("releases = %+v", list)
	}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/product/releases/1.0", "", admin)
	mustDo(t, 404, "GET", a+"/api/v1/repositories/product/releases/9.9", "", admin)

	// Protected: no delete, no overwrite (the same content again is fine), and no repository delete.
	if r := mustDo(t, 409, "DELETE", a+"/generic/libs/app/1.0/app.jar", "", admin); !strings.Contains(string(r.body), "virtual repository release") {
		t.Errorf("delete = %s", r.body)
	}
	mustDo(t, 409, "DELETE", b+"/generic/tools/cli/1.0/cli.tgz", "", admin)
	mustDo(t, 409, "PUT", a+"/generic/libs/app/1.0/app.jar", "different content", admin)
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1.0/app.jar", "content of libs/app/1.0/app.jar", admin)
	for _, name := range []string{"libs", "product"} {
		if r := mustDo(t, 409, "DELETE", a+"/api/v1/repositories/"+name, "", admin); !strings.Contains(string(r.body), "virtual repository releases") {
			t.Errorf("delete %s = %s", name, r.body)
		}
	}

	// Cleanup keeps it and says why; the rest of the folder goes.
	if _, err := nodes[0].app.Pool.Exec(ctx, `UPDATE artifacts SET updated_at = now() - interval '40 days'`); err != nil {
		t.Fatal(err)
	}
	var pv struct {
		Protected  map[string]int
		Candidates []struct{ Path string }
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/cleanup/preview", "", admin).json(t, &pv)
	if pv.Protected["virtualRelease"] != 1 || len(pv.Candidates) != 2 {
		t.Fatalf("preview = %+v", pv)
	}
	for _, c := range pv.Candidates {
		if c.Path == "app/1.0/app.jar" {
			t.Errorf("a released artifact is a cleanup candidate")
		}
	}
	mustDo(t, 202, "POST", a+"/api/v1/repositories/libs/cleanup/run", "", admin)
	waitFor(t, func() bool { return do(t, "GET", a+"/generic/libs/app/0.9/app.jar", nil, admin).code == 404 })
	mustDo(t, 200, "GET", a+"/generic/libs/app/1.0/app.jar", "", admin)

	// Managing a release needs manage on the virtual repository and on the members' paths.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"rel","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"product-manage","repositories":["product"],
		"grants":[{"user":"rel","actions":["read","manage"]}]}`, admin)
	user := map[string]string{"Authorization": "Basic " + basic("rel", userPW)}
	mustDo(t, 200, "GET", a+"/api/v1/repositories/product/releases", "", user)
	mustDo(t, 403, "POST", a+"/api/v1/repositories/product/releases", `{"name":"2.0","artifacts":[{"path":"cli/1.0/cli.tgz"}]}`, user)

	// Deleting the release lifts the protection.
	mustDo(t, 204, "DELETE", b+"/api/v1/repositories/product/releases/1.0", "", admin)
	mustDo(t, 404, "DELETE", b+"/api/v1/repositories/product/releases/1.0", "", admin)
	mustDo(t, 204, "DELETE", a+"/generic/libs/app/1.0/app.jar", "", admin)
	mustDo(t, 204, "DELETE", a+"/api/v1/repositories/product", "", admin)
	var audit struct {
		Entries []struct{ Action, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=release.delete", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "product/1.0" {
		t.Errorf("audit = %+v", audit)
	}
}

// TestReleaseRefusesMaintainedMetadata: metadata the server generates or refreshes changes as the repository does,
// so a release cannot pin it.
func TestReleaseRefusesMaintainedMetadata(t *testing.T) {
	n := cluster(t, 1)[0].url
	createRepo(t, n, `{"name":"mvn","format":"maven","kind":"local"}`)
	createRepo(t, n, `{"name":"mvnv","format":"maven","kind":"virtual","virtual":{"members":["mvn"]}}`)
	mustDo(t, 201, "PUT", n+"/maven/mvn/org/example/lib/1.0/lib-1.0.jar", "jar", admin)
	// Group metadata (plugin prefixes) is the uploaded metadata the repository stores.
	meta := `<metadata><plugins><plugin><name>Example</name><prefix>example</prefix><artifactId>example-maven-plugin</artifactId></plugin></plugins></metadata>`
	mustDo(t, 201, "PUT", n+"/maven/mvn/org/example/maven-metadata.xml", meta, admin)
	r := mustDo(t, 400, "POST", n+"/api/v1/repositories/mvnv/releases", `{"name":"1.0","artifacts":[
		{"path":"org/example/lib/1.0/lib-1.0.jar"},{"path":"org/example/maven-metadata.xml"}]}`, admin)
	if !strings.Contains(string(r.body), "mvn/org/example/maven-metadata.xml is metadata the server maintains") {
		t.Errorf("refusal = %s", r.body)
	}
	mustDo(t, 201, "POST", n+"/api/v1/repositories/mvnv/releases", `{"name":"1.0","artifacts":[
		{"path":"org/example/lib/1.0/lib-1.0.jar"}]}`, admin)
}
