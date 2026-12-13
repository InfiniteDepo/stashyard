// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"strings"
	"testing"
)

// TestPortalAPI covers the endpoints the portal adds: folder listings, artifact details with the uploader, search,
// and the system pages (nodes, storage, jobs), plus the portal itself under /ui/.
func TestPortalAPI(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"other","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"dev","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nodes[0], "dev")
	dev := map[string]string{"Authorization": "Basic " + basic("dev", userPW)}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"team-a","repositories":["libs"],"paths":["team-a/**"],
		"grants":[{"user":"dev","actions":["read","deploy"]}]}`, admin)
	for _, p := range []string{"team-a/app/1.0/app.tgz", "team-a/app/1.1/app.tgz", "team-b/secret.tgz", "README"} {
		mustDo(t, 201, "PUT", a+"/generic/libs/"+p, "content of "+p, admin)
	}
	mustDo(t, 201, "PUT", a+"/generic/libs/team-a/dev-upload.txt", "by dev", dev)
	mustDo(t, 201, "PUT", a+"/generic/other/app.tgz", "other", admin)

	type tree struct {
		Path    string
		Entries []struct {
			Name      string
			Folder    bool
			Artifacts int
			Size      int64
		}
	}
	var tr tree
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/tree", "", admin).json(t, &tr)
	if len(tr.Entries) != 3 || tr.Entries[0].Name != "team-a" || !tr.Entries[0].Folder || tr.Entries[0].Artifacts != 3 ||
		tr.Entries[1].Name != "team-b" || tr.Entries[2].Name != "README" || tr.Entries[2].Folder {
		t.Errorf("root = %+v", tr)
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/tree?path=team-a/app", "", admin).json(t, &tr)
	if tr.Path != "team-a/app/" || len(tr.Entries) != 2 || tr.Entries[0].Name != "1.0" {
		t.Errorf("team-a/app = %+v", tr)
	}
	// A path-limited reader sees only the folders holding something readable.
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/tree", "", dev).json(t, &tr)
	if len(tr.Entries) != 1 || tr.Entries[0].Name != "team-a" || tr.Entries[0].Artifacts != 3 {
		t.Errorf("dev root = %+v", tr)
	}

	var art struct {
		Path, UploadedBy string
		Size             int64
	}
	mustDo(t, 200, "GET", b+"/api/v1/repositories/libs/artifact?path=team-a/dev-upload.txt", "", admin).json(t, &art)
	if art.UploadedBy != "dev" || art.Size != int64(len("by dev")) {
		t.Errorf("artifact = %+v", art)
	}
	mustDo(t, 403, "GET", b+"/api/v1/repositories/libs/artifact?path=team-b/secret.tgz", "", dev)
	mustDo(t, 404, "GET", b+"/api/v1/repositories/libs/artifact?path=missing", "", admin)
	mustDo(t, 400, "GET", b+"/api/v1/repositories/libs/artifact", "", admin)

	var found struct {
		Results []struct{ Repository, Path string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/search?q=APP.TGZ", "", admin).json(t, &found)
	if len(found.Results) != 3 {
		t.Errorf("search = %+v", found)
	}
	mustDo(t, 200, "GET", a+"/api/v1/search?q=.tgz&repository=libs", "", dev).json(t, &found)
	for _, r := range found.Results {
		if r.Repository != "libs" || !strings.HasPrefix(r.Path, "team-a/") {
			t.Errorf("dev found %+v", r)
		}
	}
	if len(found.Results) != 2 {
		t.Errorf("dev search = %+v", found)
	}
	mustDo(t, 200, "GET", a+"/api/v1/search?q=%25_", "", admin).json(t, &found) // a literal % and _, not wildcards
	if len(found.Results) != 0 {
		t.Errorf("wildcard search = %+v", found)
	}
	mustDo(t, 400, "GET", a+"/api/v1/search?q=a", "", admin)

	// System pages are for admins.
	var nl struct {
		Nodes []struct {
			ID      string
			Healthy bool
		}
	}
	waitFor(t, func() bool {
		mustDo(t, 200, "GET", a+"/api/v1/system/nodes", "", admin).json(t, &nl)
		return len(nl.Nodes) == 2
	})
	if nl.Nodes[0].ID != "node-a" || !nl.Nodes[0].Healthy || nl.Nodes[1].ID != "node-b" {
		t.Errorf("nodes = %+v", nl)
	}
	var st struct {
		Blobs, Artifacts int
		Repositories     []struct {
			Repository string
			Artifacts  int
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/system/storage", "", admin).json(t, &st)
	if st.Artifacts != 6 || st.Blobs != 6 || len(st.Repositories) != 2 || st.Repositories[0].Repository != "libs" {
		t.Errorf("storage = %+v", st)
	}
	mustDo(t, 202, "POST", a+"/api/v1/system/gc", "", admin)
	var jq struct {
		Counts []struct{ Kind string }
		Jobs   []struct{ Kind string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/system/jobs", "", admin).json(t, &jq)
	if len(jq.Jobs) == 0 {
		t.Errorf("jobs = %+v", jq)
	}
	mustDo(t, 400, "GET", a+"/api/v1/system/jobs?state=lost", "", admin)
	for _, p := range []string{"/api/v1/system/nodes", "/api/v1/system/storage", "/api/v1/system/jobs"} {
		mustDo(t, 403, "GET", a+p, "", dev)
	}

	// Anonymous readers do not learn who uploaded an artifact.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/other", `{"name":"other","format":"generic","kind":"local","anonymousRead":true}`, admin)
	eventually(t, 200, "GET", b+"/generic/other/app.tgz")
	var pub struct{ UploadedBy string }
	mustDo(t, 200, "GET", b+"/api/v1/repositories/other/artifact?path=app.tgz", "", admin).json(t, &pub)
	if pub.UploadedBy == "" {
		t.Error("uploader missing for an authenticated caller")
	}
	if r := mustDo(t, 200, "GET", b+"/api/v1/repositories/other/artifact?path=app.tgz", "", nil); strings.Contains(string(r.body), "uploadedBy") {
		t.Errorf("anonymous artifact = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/api/v1/repositories/other/artifacts", "", nil); strings.Contains(string(r.body), "uploadedBy") {
		t.Errorf("anonymous list = %s", r.body)
	}
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"new","format":"generic","kind":"local"}`, admin)

	// The portal is served under /ui/ (the placeholder page when the binary was built without it).
	if r := mustDo(t, 200, "GET", a+"/ui/repositories/libs", "", nil); !strings.Contains(string(r.body), "<html") ||
		r.hdr.Get("Content-Security-Policy") == "" {
		t.Errorf("portal = %s %v", r.body, r.hdr)
	}
}
