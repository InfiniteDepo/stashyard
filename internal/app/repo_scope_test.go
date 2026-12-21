// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"
)

// TestRepositoryViews: administrators and those who may manage all of a repository get its full configuration;
// other readers get a reduced view, naming only the virtual members they may read.
func TestRepositoryViews(t *testing.T) {
	nd := cluster(t, 1)[0]
	u := nd.url
	createRepo(t, u, `{"name":"libs","format":"generic","kind":"local","description":"shared libraries",
		"local":{"maxUploadSize":1000}}`)
	createRepo(t, u, `{"name":"internal","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"up","format":"generic","kind":"remote",
		"remote":{"url":"https://downloads.example.org/files?channel=stable"}}`)
	createRepo(t, u, `{"name":"all","format":"generic","kind":"virtual",
		"virtual":{"members":["libs","internal","up"],"defaultDeploy":"internal"}}`)
	for _, name := range []string{"dev", "lead", "part"} {
		mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"`+name+`","password":"`+userPW+`"}`, admin)
	}
	quickPasswords(t, nd, "dev", "lead", "part")
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"readers","repositories":["libs","up","all"],
		"grants":[{"user":"dev","actions":["read"]},{"user":"lead","actions":["read"]},{"user":"part","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"lead","repositories":["all","libs"],
		"grants":[{"user":"lead","actions":["manage"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"part","repositories":["all","libs"],"paths":["x/**"],
		"grants":[{"user":"part","actions":["manage"]}]}`, admin)
	user := func(name string) map[string]string {
		return map[string]string{"Authorization": "Basic " + basic(name, userPW)}
	}
	type view map[string]json.RawMessage
	get := func(path string, hdr map[string]string) view {
		t.Helper()
		var v view
		mustDo(t, 200, "GET", u+path, "", hdr).json(t, &v)
		return v
	}
	list := func(hdr map[string]string) map[string]view {
		t.Helper()
		var l struct{ Repositories []view }
		mustDo(t, 200, "GET", u+"/api/v1/repositories", "", hdr).json(t, &l)
		out := map[string]view{}
		for _, v := range l.Repositories {
			var name string
			_ = json.Unmarshal(v["name"], &name)
			out[name] = v
		}
		return out
	}
	keys := func(v view) []string {
		var out []string
		for k := range v {
			out = append(out, k)
		}
		slices.Sort(out)
		return out
	}
	virtual := func(v view) (members []string, deploy string) {
		var vc struct {
			Members       []string
			DefaultDeploy string
		}
		_ = json.Unmarshal(v["virtual"], &vc)
		return vc.Members, vc.DefaultDeploy
	}

	// A reader: name, format, kind, description and anonymousRead; the virtual repository's readable members only.
	for _, v := range []map[string]view{list(user("dev")), {"libs": get("/api/v1/repositories/libs", user("dev")),
		"up": get("/api/v1/repositories/up", user("dev")), "all": get("/api/v1/repositories/all", user("dev"))}} {
		if len(v) != 3 {
			t.Fatalf("dev sees %d repositories", len(v))
		}
		if got := keys(v["libs"]); !slices.Equal(got, []string{"anonymousRead", "description", "format", "kind", "name"}) {
			t.Errorf("reduced local view has %v", got)
		}
		if got := keys(v["up"]); !slices.Equal(got, []string{"anonymousRead", "format", "kind", "name"}) {
			t.Errorf("reduced remote view has %v", got)
		}
		if got := keys(v["all"]); !slices.Equal(got, []string{"anonymousRead", "format", "kind", "name", "virtual"}) {
			t.Errorf("reduced virtual view has %v", got)
		}
		if m, d := virtual(v["all"]); !slices.Equal(m, []string{"libs", "up"}) || d != "" {
			t.Errorf("reduced virtual view: members %v, default deploy %q", m, d)
		}
	}
	mustDo(t, 403, "GET", u+"/api/v1/repositories/internal", "", user("dev"))

	// Manage limited to some paths is not enough for the full configuration.
	if v := get("/api/v1/repositories/libs", user("part")); v["local"] != nil {
		t.Errorf("a path-limited manager sees %v", keys(v))
	}
	if m, _ := virtual(list(user("part"))["all"]); !slices.Equal(m, []string{"libs", "up"}) {
		t.Errorf("a path-limited manager sees members %v", m)
	}

	// Manage on all of a repository, or an administrator: the full configuration.
	for _, hdr := range []map[string]string{user("lead"), admin} {
		if v := get("/api/v1/repositories/libs", hdr); v["local"] == nil || v["createdAt"] == nil {
			t.Errorf("full view has %v", keys(v))
		}
		if m, d := virtual(list(hdr)["all"]); !slices.Equal(m, []string{"libs", "internal", "up"}) || d != "internal" {
			t.Errorf("full virtual view: members %v, default deploy %q", m, d)
		}
	}
	if v := list(user("lead"))["up"]; v["remote"] != nil {
		t.Errorf("lead may not manage up, yet sees %v", keys(v))
	}
	if v := list(admin)["up"]; !strings.Contains(string(v["remote"]), "channel=stable") {
		t.Errorf("the admin's view of up = %s", v["remote"])
	}
}

// TestRepositoryWideSettingsNeedTheWholeRepository: settings and records that span a whole repository (trusted
// upstream keys, the Composer GitHub token, vulnerability exceptions and download events) need the permission on
// all of it; a grant limited to some paths does not suffice.
func TestRepositoryWideSettingsNeedTheWholeRepository(t *testing.T) {
	nd := cluster(t, 1)[0]
	u := nd.url
	const up = "http://127.0.0.1:9/upstream"
	createRepo(t, u, `{"name":"apt-remote","format":"apt","kind":"remote","remote":{"url":"`+up+`"}}`)
	createRepo(t, u, `{"name":"rpm-remote","format":"rpm","kind":"remote","remote":{"url":"`+up+`"}}`)
	createRepo(t, u, `{"name":"apk-remote","format":"apk","kind":"remote","remote":{"url":"`+up+`"}}`)
	createRepo(t, u, `{"name":"php-remote","format":"composer","kind":"remote","remote":{"url":"`+up+`"}}`)
	createRepo(t, u, `{"name":"libs","format":"generic","kind":"local"}`)
	repos := `["apt-remote","rpm-remote","apk-remote","php-remote","libs"]`
	for _, name := range []string{"part", "whole"} {
		mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"`+name+`","password":"`+userPW+`"}`, admin)
	}
	quickPasswords(t, nd, "part", "whole")
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"part","repositories":`+repos+`,"paths":["x/**"],
		"grants":[{"user":"part","actions":["read","manage","scan-exception"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"whole","repositories":`+repos+`,
		"grants":[{"user":"whole","actions":["read","manage","scan-exception"]}]}`, admin)
	part := map[string]string{"Authorization": "Basic " + basic("part", userPW)}
	whole := map[string]string{"Authorization": "Basic " + basic("whole", userPW)}

	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	exception := `{"repository":"libs","package":"pkg:npm/lodash","versions":"<4.17.21",
		"advisories":["GHSA-35jh-r3h4-6jhm"],"reason":"reviewed","expiresAt":"` + exp + `"}`
	for _, c := range []struct {
		method, path, body string
		whole              int // past the permission check: an invalid body, or success
	}{
		{"PUT", "/apt/apt-remote/trusted.gpg", "not a key", 400},
		{"DELETE", "/apt/apt-remote/trusted.gpg", "", 0},
		{"PUT", "/rpm/rpm-remote/trusted.gpg", "not a keyring", 400},
		{"DELETE", "/rpm/rpm-remote/trusted.gpg", "", 0},
		{"PUT", "/apk/apk-remote/trusted/upstream.key", "not a key", 400},
		{"PUT", "/composer/php-remote/github-token", "", 400},
		{"DELETE", "/composer/php-remote/github-token", "", 0},
		{"POST", "/api/v1/vulnerabilities/exceptions", exception, 201},
		{"GET", "/api/v1/vulnerabilities/events?repository=libs", "", 200},
		{"GET", "/api/v1/vulnerabilities/events/summary?repository=libs", "", 200},
	} {
		mustDo(t, 403, c.method, u+c.path, c.body, part)
		r := do(t, c.method, u+c.path, strings.NewReader(c.body), whole)
		if r.code == http.StatusForbidden || r.code == http.StatusUnauthorized || (c.whole != 0 && r.code != c.whole) {
			t.Errorf("%s %s with the whole repository = %d %s", c.method, c.path, r.code, r.body)
		}
	}
}

// TestVirtualServesLocallyHostedPathsFromLocalMembers: a generic virtual repository serves a path a local member
// holds from local members only, whatever the member order and whatever the caller may read.
func TestVirtualServesLocallyHostedPathsFromLocalMembers(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/octet-stream")
		_, _ = w.Write([]byte("upstream " + r.URL.Path))
	}))
	defer upstream.Close()
	nd := cluster(t, 1)[0]
	u := nd.url
	createRepo(t, u, `{"name":"files-local","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"files-remote","format":"generic","kind":"remote","remote":{"url":"`+upstream.URL+`"}}`)
	createRepo(t, u, `{"name":"files","format":"generic","kind":"virtual","virtual":{"members":["files-remote","files-local"]}}`)
	createRepo(t, u, `{"name":"outer","format":"generic","kind":"virtual","virtual":{"members":["files-remote","files"]}}`)
	mustDo(t, 201, "PUT", u+"/generic/files-local/app/1.0/app.bin", "local build", admin)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"remote-only","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "remote-only")
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"remote-only","repositories":["files","files-remote","outer"],
		"grants":[{"user":"remote-only","actions":["read"]}]}`, admin)
	remoteOnly := map[string]string{"Authorization": "Basic " + basic("remote-only", userPW)}

	for _, v := range []string{"files", "outer"} {
		if r := mustDo(t, 200, "GET", u+"/generic/"+v+"/app/1.0/app.bin", "", admin); string(r.body) != "local build" {
			t.Errorf("%s serves %q", v, r.body)
		}
		mustDo(t, 404, "GET", u+"/generic/"+v+"/app/1.0/app.bin", "", remoteOnly)
		if r := mustDo(t, 200, "GET", u+"/generic/"+v+"/other/1.0/other.bin", "", remoteOnly); !bytes.HasPrefix(r.body, []byte("upstream ")) {
			t.Errorf("%s serves %q for a path no local member holds", v, r.body)
		}
	}
}

// TestDockerVirtualServesLocallyHostedImagesFromLocalMembers: a Docker virtual repository serves an image a local
// member hosts from local members only, also through nested virtual repositories: the upstream's image of the same
// name is neither pulled nor listed, nor are its referrers; pushes through the virtual repository still work.
func TestDockerVirtualServesLocallyHostedImagesFromLocalMembers(t *testing.T) {
	localConfig := []byte(`{"os":"linux"}`)
	lc := "sha256:" + sum(localConfig)
	localMan := imageManifest(lc, len(localConfig), nil, nil)
	ld := "sha256:" + sum(localMan)
	config := []byte(`{"os":"linux","upstream":true}`)
	cfg := "sha256:" + sum(config)
	man := imageManifest(cfg, len(config), nil, nil)
	md := "sha256:" + sum(man)
	// An upstream referrer of the local image's manifest, as a signature published under the same name.
	sig := imageManifest(cfg, len(config), nil, map[string]any{"artifactType": "application/example",
		"subject": map[string]any{"mediaType": ociManifest, "digest": ld, "size": len(localMan)}})
	sd := "sha256:" + sum(sig)
	manifest := func(w http.ResponseWriter, r *http.Request, b []byte, d string) {
		w.Header().Set("Content-Type", ociManifest)
		w.Header().Set("Docker-Content-Digest", d)
		w.Header().Set("Content-Length", fmt.Sprint(len(b)))
		if r.Method != http.MethodHead {
			_, _ = w.Write(b)
		}
	}
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		switch {
		case p == "/v2/":
		case strings.HasSuffix(p, "/manifests/1.0") || strings.HasSuffix(p, "/manifests/"+md):
			manifest(w, r, man, md)
		case strings.HasSuffix(p, "/manifests/sig") || strings.HasSuffix(p, "/manifests/"+sd):
			manifest(w, r, sig, sd)
		case strings.HasSuffix(p, "/blobs/"+cfg):
			w.Header().Set("Docker-Content-Digest", cfg)
			_, _ = w.Write(config)
		case strings.HasSuffix(p, "/tags/list"):
			name := strings.TrimSuffix(strings.TrimPrefix(p, "/v2/"), "/tags/list")
			_, _ = fmt.Fprintf(w, `{"name":%q,"tags":["1.0"]}`, name)
		default:
			http.NotFound(w, r)
		}
	}))
	defer upstream.Close()
	nd := cluster(t, 1)[0]
	u := nd.url
	createRepo(t, u, `{"name":"containers","format":"docker","kind":"local"}`)
	createRepo(t, u, `{"name":"hub","format":"docker","kind":"remote","remote":{"url":"`+upstream.URL+`"}}`)
	createRepo(t, u, `{"name":"all","format":"docker","kind":"virtual","virtual":{"members":["hub","containers"],
		"defaultDeploy":"containers"}}`)
	// Nested: the local member one level down, and a remote at each level.
	createRepo(t, u, `{"name":"inner","format":"docker","kind":"virtual","virtual":{"members":["containers"]}}`)
	createRepo(t, u, `{"name":"outer","format":"docker","kind":"virtual","virtual":{"members":["hub","inner"]}}`)
	createRepo(t, u, `{"name":"top","format":"docker","kind":"virtual","virtual":{"members":["hub","all"]}}`)
	if d := pushBlob(t, u, "containers/team/app", localConfig, admin); d != lc {
		t.Fatalf("config digest %s", d)
	}
	mustDo(t, 201, "PUT", u+"/v2/containers/team/app/manifests/2.0", string(localMan), with(admin, "Content-Type", ociManifest))
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"remote-only","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "remote-only")
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"remote-only","repositories":["all","hub","outer","top"],
		"grants":[{"user":"remote-only","actions":["read"]}]}`, admin)
	remoteOnly := map[string]string{"Authorization": "Basic " + basic("remote-only", userPW)}

	// The remote itself caches the upstream's signature, and lists it as a referrer.
	mustDo(t, 200, "GET", u+"/v2/hub/team/app/manifests/sig", "", admin)
	type index struct{ Manifests []struct{ Digest string } }
	digests := func(ix index) []string {
		var out []string
		for _, m := range ix.Manifests {
			out = append(out, m.Digest)
		}
		return out
	}
	var refs index
	mustDo(t, 200, "GET", u+"/v2/hub/team/app/referrers/"+ld, "", admin).json(t, &refs)
	if !slices.Contains(digests(refs), sd) {
		t.Fatalf("the remote's referrers = %v", digests(refs))
	}

	for _, v := range []string{"all", "outer", "top"} {
		for _, hdr := range []map[string]string{admin, remoteOnly} {
			mustDo(t, 404, "GET", u+"/v2/"+v+"/team/app/manifests/1.0", "", hdr)
			mustDo(t, 404, "GET", u+"/v2/"+v+"/team/app/manifests/"+md, "", hdr)
			mustDo(t, 404, "GET", u+"/v2/"+v+"/team/app/manifests/sig", "", hdr)
			mustDo(t, 404, "GET", u+"/v2/"+v+"/team/app/blobs/"+cfg, "", hdr)
			var tags struct{ Tags []string }
			mustDo(t, 200, "GET", u+"/v2/"+v+"/team/app/tags/list", "", hdr).json(t, &tags)
			if slices.Contains(tags.Tags, "1.0") {
				t.Errorf("%s: tags of a locally hosted image include the upstream's: %v", v, tags.Tags)
			}
			mustDo(t, 200, "GET", u+"/v2/"+v+"/team/app/referrers/"+ld, "", hdr).json(t, &refs)
			if slices.Contains(digests(refs), sd) {
				t.Errorf("%s: referrers of a locally hosted image include the upstream's: %v", v, digests(refs))
			}
			// Images no local member hosts come from the upstream.
			mustDo(t, 200, "GET", u+"/v2/"+v+"/library/base/manifests/1.0", "", hdr)
		}
		mustDo(t, 200, "GET", u+"/v2/"+v+"/team/app/manifests/2.0", "", admin)
		mustDo(t, 404, "GET", u+"/v2/"+v+"/team/app/manifests/2.0", "", remoteOnly)
	}

	// A push through the virtual repository goes to the local member as before; the upstream's blobs of the image
	// are not offered to it, so the client uploads what it needs.
	mustDo(t, 404, "HEAD", u+"/v2/all/team/app/blobs/"+cfg, "", admin)
	newConfig := []byte(`{"os":"linux","version":3}`)
	nc := pushBlob(t, u, "all/team/app", newConfig, admin)
	mustDo(t, 201, "PUT", u+"/v2/all/team/app/manifests/3.0",
		string(imageManifest(nc, len(newConfig), nil, nil)), with(admin, "Content-Type", ociManifest))
	mustDo(t, 200, "GET", u+"/v2/containers/team/app/manifests/3.0", "", admin)
	mustDo(t, 200, "GET", u+"/v2/all/team/app/manifests/3.0", "", admin)
}
