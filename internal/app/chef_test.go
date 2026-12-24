// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// chefCookbook builds a cookbook tarball as knife supermarket share makes it: <name>/metadata.json, with
// metadata.rb beside it, and any extra entries.
func chefCookbook(t *testing.T, name, version string, deps map[string]string, extra ...*tar.Header) []byte {
	t.Helper()
	if deps == nil {
		deps = map[string]string{}
	}
	m, _ := json.Marshal(map[string]any{"name": name, "version": version, "maintainer": "Corp", "description": "The " + name + " cookbook",
		"license": "Apache-2.0", "dependencies": deps, "platforms": map[string]string{"ubuntu": ">= 20.04"}})
	top := strings.ToLower(name)
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: top + "/", Mode: 0o755, Typeflag: tar.TypeDir})
	for _, f := range []struct{ name, body string }{{"metadata.json", string(m)},
		{"metadata.rb", "name '" + name + "'\nversion '" + version + "'\n"}, {"recipes/default.rb", "log 'hello'\n"}} {
		_ = tw.WriteHeader(&tar.Header{Name: top + "/" + f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	for _, h := range extra {
		_ = tw.WriteHeader(h)
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// chefShare is a share as knife supermarket share sends it: the tarball, then {"category": ...}.
func chefShare(tarball []byte, category string) (string, string) {
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fw, _ := mw.CreateFormFile("tarball", "cookbook.tgz")
	_, _ = fw.Write(tarball)
	_ = mw.WriteField("cookbook", `{"category":"`+category+`"}`)
	_ = mw.Close()
	return b.String(), mw.FormDataContentType()
}

// TestChefRepository covers sharing (multipart as knife sends it, the file itself, a retried and a conflicting
// share, refused tarballs), the universe Berkshelf reads, cookbooks and versions as knife and Berkshelf read them,
// lists and searches, a remote (the universe cached, a tarball fetched once and checked against the size and
// SHA-256 the upstream gives and its own metadata, refused answers), names in any case, dependency confusion, a
// path-limited reader, a private member, the X-JFrog-Art-Api header Berkshelf sends, and deletes.
func TestChefRepository(t *testing.T) {
	apt1 := chefCookbook(t, "apt", "1.0", nil)
	apt2 := chefCookbook(t, "apt", "2.0.0", map[string]string{"yum": ">= 1.0"})
	evil := chefCookbook(t, "other", "1.0.0", nil)
	linked := chefCookbook(t, "acme_link", "1.0.0", nil, &tar.Header{Name: "acme_link/files/x", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink})
	var hits atomic.Int32
	var up *httptest.Server
	version := func(w http.ResponseWriter, v, file string, size int, sha string) {
		_ = json.NewEncoder(w).Encode(map[string]any{"version": v, "file": file, "tarball_file_size": size, "tarball_sha256": sha,
			"license": "Apache-2.0"})
	}
	entry := func(deps map[string]string) map[string]any {
		return map[string]any{"location_type": "opscode", "location_path": up.URL + "/api/v1", "download_url": up.URL + "/x",
			"dependencies": deps}
	}
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/universe":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"apt":        map[string]any{"1.0": entry(nil), "2.0.0": entry(map[string]string{"Yum": ">= 1.0"}), "3.0.0": map[string]any{"location_type": "uri"}},
				"Upper":      map[string]any{"1.0.0": entry(nil)},
				"acme_bad":   map[string]any{"1.0.0": entry(nil)},
				"acme_size":  map[string]any{"1.0.0": entry(nil)},
				"acme_evil":  map[string]any{"1.0.0": entry(nil)},
				"acme_far":   map[string]any{"1.0.0": entry(nil)},
				"acme_link":  map[string]any{"1.0.0": entry(nil)},
				"corp_tools": map[string]any{"9.9.9": entry(nil)},
				"bad name":   map[string]any{"1.0.0": entry(nil)},
			})
		case "/api/v1/cookbooks/apt/versions/1.0":
			version(w, "1.0", up.URL+"/files/apt-1.0.tgz", len(apt1), "") // as the Supermarket: no SHA-256
		case "/api/v1/cookbooks/apt/versions/2.0.0":
			version(w, "2.0.0", "/files/apt-2.0.0.tgz", len(apt2), sum(apt2))
		case "/api/v1/cookbooks/upper/versions/1.0.0":
			version(w, "1.0.0", "/files/upper.tgz", 0, "")
		case "/api/v1/cookbooks/acme_bad/versions/1.0.0":
			version(w, "1.0.0", "/files/apt-2.0.0.tgz", len(apt2), strings.Repeat("0", 64))
		case "/api/v1/cookbooks/acme_size/versions/1.0.0":
			version(w, "1.0.0", "/files/apt-1.0.tgz", len(apt1)+1, "")
		case "/api/v1/cookbooks/acme_evil/versions/1.0.0":
			version(w, "1.0.0", "/files/evil.tgz", len(evil), "")
		case "/api/v1/cookbooks/acme_far/versions/1.0.0":
			version(w, "1.0.0", "https://cdn.example.org/far.tgz", len(apt1), "")
		case "/api/v1/cookbooks/acme_link/versions/1.0.0":
			version(w, "1.0.0", "/files/linked.tgz", len(linked), "")
		case "/files/apt-1.0.tgz":
			_, _ = w.Write(apt1)
		case "/files/apt-2.0.0.tgz":
			hits.Add(1)
			_, _ = w.Write(apt2)
		case "/files/upper.tgz":
			_, _ = w.Write(chefCookbook(t, "Upper", "1.0.0", nil))
		case "/files/evil.tgz":
			_, _ = w.Write(evil)
		case "/files/linked.tgz":
			_, _ = w.Write(linked)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"chef-local","format":"chef","kind":"local"}`)
	createRepo(t, u, `{"name":"chef-secret","format":"chef","kind":"local"}`)
	createRepo(t, u, `{"name":"chef-remote","format":"chef","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"chefs","format":"chef","kind":"virtual","virtual":{"members":["chef-local","chef-secret","chef-remote"],"defaultDeploy":"chef-local"}}`)
	base := u + "/chef/chefs"
	api := base + "/api/v1"
	key := strings.TrimPrefix(admin["Authorization"], "Bearer ")
	berks := map[string]string{"X-JFrog-Art-Api": key} // Berkshelf's artifactory source sends its api_key so

	// Share: multipart as knife sends it, or the file itself.
	m1 := chefCookbook(t, "corp_tools", "1.0.0", nil)
	m2 := chefCookbook(t, "Corp_Tools", "1.1", map[string]string{"apt": ">= 2.0"})
	share := func(want int, tarball []byte, hdr map[string]string) resp {
		body, ct := chefShare(tarball, "Utilities")
		h := map[string]string{"Content-Type": ct}
		for k, v := range hdr {
			h[k] = v
		}
		return mustDo(t, want, "POST", api+"/cookbooks", body, h)
	}
	share(401, m1, nil)
	var shared struct {
		URI     string `json:"uri"`
		Version string `json:"version"`
	}
	share(201, m1, admin).json(t, &shared)
	if shared.URI != api+"/cookbooks/corp_tools" || shared.Version != "1.0.0" {
		t.Errorf("share = %+v", shared)
	}
	share(201, m1, admin) // a retried share
	if r := share(409, chefCookbook(t, "corp_tools", "1.0.0", map[string]string{"x": "1"}), admin); !strings.Contains(string(r.body), "Version already exists") {
		t.Errorf("a conflicting share: %s", r.body) // the words knife recognises
	}
	share(201, m2, berks)
	mustDo(t, 201, "POST", api+"/cookbooks", string(chefCookbook(t, "corp_tools", "1.2.0", nil)), map[string]string{"Authorization": admin["Authorization"],
		"Content-Type": "application/gzip"})
	if r := share(400, []byte("not a cookbook"), admin); !strings.Contains(string(r.body), `"error_messages"`) {
		t.Errorf("an error not in the Supermarket's form: %s", r.body)
	}
	share(400, chefCookbook(t, "corp_tools", "1.0.0-rc.1", nil), admin)
	share(400, chefCookbook(t, "corp_tools", "3.0.0", map[string]string{"bad name": ">= 1.0"}), admin)
	share(400, chefCookbook(t, "linked", "1.0.0", nil, &tar.Header{Name: "linked/x", Linkname: "linked/metadata.json", Typeflag: tar.TypeLink}), admin)
	mustDo(t, 201, "POST", u+"/chef/chef-secret/api/v1/cookbooks", string(chefCookbook(t, "secret_cb", "1.0.0", nil)), admin)

	// The universe, as Berkshelf reads it: every version, with the links it follows.
	type entryT struct {
		LocationType string            `json:"location_type"`
		LocationPath string            `json:"location_path"`
		DownloadURL  string            `json:"download_url"`
		Dependencies map[string]string `json:"dependencies"`
	}
	var universe map[string]map[string]entryT
	mustDo(t, 200, "GET", base+"/universe", "", berks).json(t, &universe)
	ct := universe["corp_tools"]
	if len(ct) != 3 || ct["1.1.0"].LocationType != "opscode" || ct["1.1.0"].LocationPath != api ||
		ct["1.1.0"].DownloadURL != api+"/cookbooks/corp_tools/versions/1.1.0/download" || ct["1.1.0"].Dependencies["apt"] != ">= 2.0" {
		t.Errorf("universe corp_tools = %+v", ct)
	}
	if len(universe["apt"]) != 2 || universe["apt"]["2.0.0"].Dependencies["yum"] != ">= 1.0" || universe["upper"] == nil ||
		universe["secret_cb"] == nil || universe["bad name"] != nil {
		t.Errorf("universe = %v", universe)
	}
	mustDo(t, 200, "GET", api+"/universe", "", berks)
	mustDo(t, 401, "GET", base+"/universe", "", nil)
	mustDo(t, 401, "GET", base+"/universe", "", map[string]string{"X-JFrog-Art-Api": "not-a-key"})

	// A cookbook and a version, as knife and Berkshelf read them (Berkshelf writes 1.1.0 as 1_1_0).
	var cb struct {
		Name     string   `json:"name"`
		Category string   `json:"category"`
		Latest   string   `json:"latest_version"`
		Versions []string `json:"versions"`
		Maint    string   `json:"maintainer"`
	}
	mustDo(t, 200, "GET", api+"/cookbooks/Corp_Tools", "", berks).json(t, &cb)
	if cb.Name != "corp_tools" || cb.Latest != api+"/cookbooks/corp_tools/versions/1.2.0" || len(cb.Versions) != 3 ||
		cb.Versions[2] != api+"/cookbooks/corp_tools/versions/1.0.0" || cb.Category != "Other" || cb.Maint != "Corp" {
		t.Errorf("cookbook = %+v", cb)
	}
	var ver struct {
		Version      string            `json:"version"`
		File         string            `json:"file"`
		Size         int               `json:"tarball_file_size"`
		SHA256       string            `json:"tarball_sha256"`
		Dependencies map[string]string `json:"dependencies"`
		License      string            `json:"license"`
	}
	mustDo(t, 200, "GET", api+"/cookbooks/corp_tools/versions/1_1_0", "", berks).json(t, &ver)
	if ver.Version != "1.1.0" || ver.File != api+"/cookbooks/corp_tools/versions/1.1.0/download" || ver.Size != len(m2) ||
		ver.SHA256 != sum(m2) || ver.Dependencies["apt"] != ">= 2.0" || ver.License != "Apache-2.0" {
		t.Errorf("version = %+v", ver)
	}
	if r := mustDo(t, 200, "GET", ver.File, "", berks); !bytes.Equal(r.body, m2) {
		t.Error("downloaded cookbook differs")
	}
	mustDo(t, 200, "GET", api+"/cookbooks/corp_tools/versions/latest", "", berks).json(t, &ver)
	if ver.Version != "1.2.0" {
		t.Errorf("latest = %+v", ver)
	}
	mustDo(t, 200, "GET", api+"/cookbooks/corp_tools/versions/latest/download", "", berks)
	// A cookbook the repository does not have is a 404, as the Supermarket answers it: knife and Berkshelf rely on it.
	if r := mustDo(t, 404, "GET", api+"/cookbooks/nope", "", berks); !strings.Contains(string(r.body), `"NOT_FOUND"`) {
		t.Errorf("an unknown cookbook = %s", r.body)
	}
	mustDo(t, 404, "GET", api+"/cookbooks/nope/versions/1.0.0", "", berks)
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools/versions/9.0.0", "", berks)
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools/versions/x", "", berks)
	mustDo(t, 404, "GET", api+"/cookbooks/_chef", "", berks)

	// Lists and searches; nothing found is an empty page.
	type page struct {
		Start int `json:"start"`
		Total int `json:"total"`
		Items []struct {
			Name string `json:"cookbook_name"`
			Desc string `json:"cookbook_description"`
			URL  string `json:"cookbook"`
		} `json:"items"`
	}
	var pg page
	mustDo(t, 200, "GET", api+"/cookbooks?start=1&items=2", "", berks).json(t, &pg)
	if pg.Total != 9 || pg.Start != 1 || len(pg.Items) != 2 || pg.Items[0].Name != "acme_evil" {
		t.Errorf("list = %+v", pg)
	}
	mustDo(t, 200, "GET", api+"/search?q=TOOLS", "", berks).json(t, &pg)
	if pg.Total != 1 || pg.Items[0].Name != "corp_tools" || pg.Items[0].Desc != "The corp_tools cookbook" || pg.Items[0].URL != api+"/cookbooks/corp_tools" {
		t.Errorf("search = %+v", pg)
	}
	if r := mustDo(t, 200, "GET", api+"/search?q=nothing-like-it", "", berks); !strings.Contains(string(r.body), `"items":[]`) {
		t.Errorf("an empty search = %s", r.body)
	}
	mustDo(t, 400, "GET", api+"/cookbooks?items=x", "", berks)

	// The remote: versions from the cached universe, a tarball fetched once and checked.
	mustDo(t, 200, "GET", api+"/cookbooks/apt", "", berks).json(t, &cb)
	if len(cb.Versions) != 2 || cb.Latest != api+"/cookbooks/apt/versions/2.0.0" {
		t.Errorf("remote cookbook = %+v", cb)
	}
	for range 2 {
		if r := mustDo(t, 200, "GET", api+"/cookbooks/apt/versions/2.0.0/download", "", berks); !bytes.Equal(r.body, apt2) {
			t.Error("remote cookbook differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream tarball fetched %d times", hits.Load())
	}
	// 1.0 as the upstream writes it is 1.0.0 here; the upstream is asked for 1.0.
	if r := mustDo(t, 200, "GET", u+"/chef/chef-remote/api/v1/cookbooks/APT/versions/1_0_0/download", "", berks); !bytes.Equal(r.body, apt1) {
		t.Error("remote apt 1.0 differs")
	}
	mustDo(t, 200, "GET", u+"/chef/chef-remote/api/v1/cookbooks/apt/versions/1.0.0", "", berks).json(t, &ver)
	if ver.SHA256 != sum(apt1) || ver.License != "Apache-2.0" {
		t.Errorf("a cached remote version = %+v", ver)
	}
	mustDo(t, 200, "GET", u+"/chef/chef-remote/api/v1/cookbooks/upper/versions/1.0.0/download", "", berks)
	for _, name := range []string{"acme_bad", "acme_size", "acme_evil", "acme_far", "acme_link"} {
		mustDo(t, 502, "GET", u+"/chef/chef-remote/api/v1/cookbooks/"+name+"/versions/1.0.0/download", "", berks)
	}
	mustDo(t, 404, "GET", u+"/chef/chef-remote/api/v1/cookbooks/apt/versions/3.0.0/download", "", berks) // not on the Supermarket API

	// The upstream's corp_tools is never offered through the virtual repository.
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools/versions/9.9.9", "", berks)
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools/versions/9.9.9/download", "", berks)
	mustDo(t, 200, "GET", u+"/chef/chef-remote/api/v1/cookbooks/corp_tools/versions/9.9.9", "", berks) // the remote itself still has it

	// A path-limited reader sees only what it may read, and nothing of a member it may not read.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"chefdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, u, "chefdev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"chef-dev","repositories":["chefs","chef-local","chef-remote"],
		"paths":["apt/**"],"grants":[{"user":"chefdev","actions":["read"]}]}`, admin)
	universe = nil
	mustDo(t, 200, "GET", base+"/universe", "", dev).json(t, &universe)
	if len(universe) != 1 || len(universe["apt"]) != 2 {
		t.Errorf("a path-limited universe = %v", universe)
	}
	mustDo(t, 200, "GET", api+"/search?q=secret", "", dev).json(t, &pg)
	if pg.Total != 0 {
		t.Errorf("a private member's cookbooks listed: %+v", pg)
	}
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools", "", dev)
	mustDo(t, 404, "GET", api+"/cookbooks/secret_cb", "", dev)
	mustDo(t, 403, "GET", api+"/cookbooks/secret_cb/versions/1.0.0/download", "", dev)
	mustDo(t, 200, "GET", api+"/cookbooks/apt", "", dev)
	mustDo(t, 403, "GET", api+"/cookbooks/corp_tools/versions/1.0.0/download", "", dev)
	body, ctype := chefShare(chefCookbook(t, "apt", "9.0.0", nil), "Other")
	mustDo(t, 403, "POST", api+"/cookbooks", body, map[string]string{"Authorization": dev["Authorization"], "Content-Type": ctype})

	// Delete one version, then unshare the rest.
	mustDo(t, 405, "DELETE", u+"/chef/chef-remote/api/v1/cookbooks/apt/versions/2.0.0", "", admin)
	mustDo(t, 403, "DELETE", api+"/cookbooks/corp_tools/versions/1.0.0", "", dev)
	mustDo(t, 200, "DELETE", api+"/cookbooks/corp_tools/versions/1_0_0", "", admin)
	mustDo(t, 404, "GET", api+"/cookbooks/corp_tools/versions/1.0.0", "", admin)
	// An unshare tells a caller who may not delete nothing of what a repository holds: the same answer whether the
	// cookbook is there or not, directly and through the virtual repository.
	for _, repoAPI := range []string{api, u + "/chef/chef-local/api/v1", u + "/chef/chef-secret/api/v1"} {
		for _, name := range []string{"corp_tools", "secret_cb", "no_such_cb"} {
			mustDo(t, 401, "DELETE", repoAPI+"/cookbooks/"+name, "", nil)
			mustDo(t, 403, "DELETE", repoAPI+"/cookbooks/"+name, "", dev)
		}
	}
	mustDo(t, 403, "DELETE", api+"/cookbooks/corp_tools", "", dev)
	mustDo(t, 200, "DELETE", api+"/cookbooks/CORP_TOOLS", "", admin)
	mustDo(t, 404, "GET", u+"/chef/chef-local/api/v1/cookbooks/corp_tools", "", admin)
	mustDo(t, 404, "DELETE", api+"/cookbooks/corp_tools", "", admin)
	// With no local copy left, the upstream's corp_tools is offered again.
	mustDo(t, 200, "GET", api+"/cookbooks/corp_tools/versions/9.9.9", "", admin)
	mustDo(t, 405, "POST", u+"/chef/chef-remote/api/v1/cookbooks", body, map[string]string{"Authorization": admin["Authorization"], "Content-Type": ctype})

	// A local cookbook shared with another case of its name still hides the remote's: one cookbook, stored once.
	share(201, chefCookbook(t, "APT", "5.0.0", nil), admin)
	for _, name := range []string{"apt", "Apt"} {
		mustDo(t, 200, "GET", api+"/cookbooks/"+name, "", admin).json(t, &cb)
		if len(cb.Versions) != 1 || cb.Latest != api+"/cookbooks/apt/versions/5.0.0" {
			t.Errorf("%s through the virtual repository = %+v", name, cb)
		}
	}
	universe = nil
	mustDo(t, 200, "GET", base+"/universe", "", admin).json(t, &universe)
	if len(universe["apt"]) != 1 || universe["APT"] != nil {
		t.Errorf("universe apt = %v", universe["apt"])
	}
	mustDo(t, 404, "GET", api+"/cookbooks/apt/versions/2.0.0/download", "", admin)
	mustDo(t, 200, "GET", u+"/chef/chef-local/api/v1/cookbooks/apt/versions/5.0.0/download", "", admin)
}
