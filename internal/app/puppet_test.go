// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// puppetModule builds a module as pdk build does: <owner>-<name>-<version>/metadata.json.
func puppetModule(t *testing.T, name, version string, deps []map[string]string, extra string) []byte {
	t.Helper()
	m, _ := json.Marshal(map[string]any{"name": name, "version": version, "author": "acme", "summary": "A module",
		"license": "Apache-2.0", "source": "https://git.example.org/" + name, "dependencies": deps})
	top := strings.Replace(name, "/", "-", 1) + "-" + version
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: top + "/", Mode: 0o755, Typeflag: tar.TypeDir})
	for _, f := range []struct{ name, body string }{{"metadata.json", string(m)}, {"README.md", extra}} {
		_ = tw.WriteHeader(&tar.Header{Name: top + "/" + f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// forgeRelease is a release as forgeapi.puppet.com gives it.
func forgeRelease(name, version string, archive []byte, fileURI string, sha string) map[string]any {
	slug := name + "-" + version
	if sha == "" {
		sha = sum(archive)
	}
	return map[string]any{"uri": "/v3/releases/" + slug, "slug": slug, "version": version,
		"module":   map[string]any{"slug": name, "deprecated_at": nil},
		"metadata": map[string]any{"name": name, "version": version, "dependencies": []any{}},
		"file_uri": fileURI, "file_size": len(archive), "file_md5": md5hex(archive), "file_sha256": sha,
		"created_at": "2026-01-02 03:04:05 -0800", "deleted_at": nil}
}

// TestPuppetRepository covers publishing (JSON as the puppet_forge gem sends it, multipart, the file itself, a
// conflicting release), release listings with the pagination links puppet follows, modules as r10k reads them, a
// remote (releases through every page, files fetched once and checked against the upstream's SHA-256, refused
// answers), dependency confusion, a path-limited reader and deletes.
func TestPuppetRepository(t *testing.T) {
	upArchive := puppetModule(t, "acme-net", "2.0.0", nil, "upstream")
	oldArchive := puppetModule(t, "acme-net", "1.0.0", nil, "old")
	var hits atomic.Int32
	var up *httptest.Server
	page := func(w http.ResponseWriter, next any, rs ...map[string]any) {
		_ = json.NewEncoder(w).Encode(map[string]any{"pagination": map[string]any{"next": next}, "results": rs})
	}
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		switch {
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-net" && q.Get("offset") == "":
			page(w, "/v3/releases?module=acme-net&limit=100&offset=1",
				forgeRelease("acme-net", "2.0.0", upArchive, "/v3/files/acme-net-2.0.0.tar.gz", ""))
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-net":
			deleted := forgeRelease("acme-net", "0.9.0", oldArchive, "/v3/files/x", "")
			deleted["deleted_at"] = "2026-01-01 00:00:00 -0800"
			page(w, nil, forgeRelease("acme-net", "1.0.0", oldArchive, "/v3/files/acme-net-1.0.0.tar.gz", ""), deleted,
				forgeRelease("acme-net", "nope", oldArchive, "/v3/files/x", ""))
		case r.URL.Path == "/v3/files/acme-net-2.0.0.tar.gz":
			hits.Add(1)
			_, _ = w.Write(upArchive)
		case r.URL.Path == "/v3/files/acme-net-1.0.0.tar.gz":
			_, _ = w.Write(oldArchive)
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-bad":
			page(w, nil, forgeRelease("acme-bad", "1.0.0", upArchive, "/v3/files/acme-net-2.0.0.tar.gz", strings.Repeat("0", 64)))
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-evil":
			page(w, nil, forgeRelease("other-evil", "1.0.0", upArchive, "/v3/files/acme-net-2.0.0.tar.gz", ""))
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-far":
			page(w, nil, forgeRelease("acme-far", "1.0.0", upArchive, "https://cdn.example.org/far.tar.gz", ""))
		case r.URL.Path == "/v3/releases" && q.Get("module") == "acme-away":
			page(w, "https://registry.example.org/v3/releases?module=acme-away&offset=1",
				forgeRelease("acme-away", "1.0.0", upArchive, "/v3/files/acme-net-2.0.0.tar.gz", ""))
		case r.URL.Path == "/v3/releases" && q.Get("module") == "corp-tools":
			// The upstream also has the locally hosted module: never offered through the virtual repository.
			page(w, nil, forgeRelease("corp-tools", "9.9.9", upArchive, "/v3/files/acme-net-2.0.0.tar.gz", ""))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"pup-local","format":"puppet","kind":"local"}`)
	createRepo(t, u, `{"name":"pup-remote","format":"puppet","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"puppets","format":"puppet","kind":"virtual","virtual":{"members":["pup-local","pup-remote"],"defaultDeploy":"pup-local"}}`)
	base := u + "/puppet/puppets"
	key := strings.TrimPrefix(admin["Authorization"], "Bearer ")
	bare := map[string]string{"Authorization": key} // r10k sends a token that is not 64 hex digits as it is

	// Publish: JSON (base64 with line breaks, as Ruby's Base64.encode64 writes it), multipart, or the file itself.
	m1 := puppetModule(t, "corp-tools", "1.0.0", nil, "one")
	m2 := puppetModule(t, "corp/tools", "1.1.0", []map[string]string{{"name": "acme/net", "version_requirement": ">= 2.0.0 < 3.0.0"}}, "two")
	m3 := puppetModule(t, "corp-tools", "1.2.0-rc.1", nil, "three")
	jsonBody := func(b []byte) string {
		enc := base64.StdEncoding.EncodeToString(b)
		var lines []string
		for len(enc) > 60 {
			lines, enc = append(lines, enc[:60]), enc[60:]
		}
		j, _ := json.Marshal(map[string]string{"file": strings.Join(append(lines, enc), "\n") + "\n"})
		return string(j)
	}
	jsonHdr := map[string]string{"Authorization": key, "Content-Type": "application/json"}
	mustDo(t, 401, "POST", base+"/v3/releases", jsonBody(m1), map[string]string{"Content-Type": "application/json"})
	var pub struct {
		Slug    string `json:"slug"`
		FileURI string `json:"file_uri"`
	}
	mustDo(t, 201, "POST", base+"/v3/releases", jsonBody(m1), jsonHdr).json(t, &pub)
	if pub.Slug != "corp-tools-1.0.0" || pub.FileURI != "/v3/files/corp-tools-1.0.0.tar.gz" {
		t.Errorf("publish = %+v", pub)
	}
	mustDo(t, 201, "POST", base+"/v3/releases", jsonBody(m1), jsonHdr) // a retried publish
	mustDo(t, 409, "POST", base+"/v3/releases", jsonBody(puppetModule(t, "corp-tools", "1.0.0", nil, "other")), jsonHdr)
	mustDo(t, 400, "POST", base+"/v3/releases", `{"file":""}`, jsonHdr)
	if r := mustDo(t, 400, "POST", base+"/v3/releases", jsonBody([]byte("not a module")), jsonHdr); !strings.Contains(string(r.body), `"message"`) {
		t.Errorf("an error not in the Forge form: %s", r.body)
	}
	mustDo(t, 400, "POST", base+"/v3/releases", jsonBody(puppetModule(t, "Corp-Tools", "1.0.0", nil, "")), jsonHdr)
	mustDo(t, 400, "POST", base+"/v3/releases", jsonBody(puppetModule(t, "corp-tools", "1.0", nil, "")), jsonHdr)
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	fw, _ := mw.CreateFormFile("file", "corp-tools-1.1.0.tar.gz")
	_, _ = fw.Write(m2)
	_ = mw.Close()
	mustDo(t, 201, "POST", base+"/v3/releases", mp.String(), map[string]string{"Authorization": key, "Content-Type": mw.FormDataContentType()})
	mustDo(t, 201, "POST", base+"/v3/releases", string(m3), map[string]string{"Authorization": key, "Content-Type": "application/gzip"})

	// A module's releases, paged as puppet module install follows them: the links are paths it appends to the
	// repository URL.
	type release struct {
		Slug       string `json:"slug"`
		Version    string `json:"version"`
		FileURI    string `json:"file_uri"`
		FileSHA256 string `json:"file_sha256"`
		FileMD5    string `json:"file_md5"`
		Metadata   struct {
			Name         string `json:"name"`
			Dependencies []struct {
				Name string `json:"name"`
			} `json:"dependencies"`
		} `json:"metadata"`
	}
	type releases struct {
		Pagination struct {
			Total int     `json:"total"`
			Next  *string `json:"next"`
		} `json:"pagination"`
		Results []release `json:"results"`
	}
	var p1, p2 releases
	mustDo(t, 200, "GET", base+"/v3/releases?module=corp-tools&sort_by=version&limit=2&exclude_fields=readme+changelog", "", bare).json(t, &p1)
	if p1.Pagination.Total != 3 || len(p1.Results) != 2 || p1.Results[0].Version != "1.2.0-rc.1" ||
		p1.Results[1].Version != "1.1.0" || p1.Pagination.Next == nil {
		t.Fatalf("first page = %+v", p1)
	}
	mustDo(t, 200, "GET", base+*p1.Pagination.Next, "", bare).json(t, &p2)
	if len(p2.Results) != 1 || p2.Results[0].Version != "1.0.0" || p2.Pagination.Next != nil {
		t.Errorf("second page = %+v", p2)
	}
	r2 := p1.Results[1]
	if r2.Slug != "corp-tools-1.1.0" || r2.FileSHA256 != sum(m2) || r2.FileMD5 != md5hex(m2) ||
		r2.Metadata.Name != "corp/tools" || len(r2.Metadata.Dependencies) != 1 || r2.FileURI != "/v3/files/corp-tools-1.1.0.tar.gz" {
		t.Errorf("release = %+v", r2)
	}
	if r := mustDo(t, 200, "GET", base+r2.FileURI, "", bare); !bytes.Equal(r.body, m2) {
		t.Error("downloaded module differs")
	}
	mustDo(t, 400, "GET", base+"/v3/releases", "", bare)
	mustDo(t, 400, "GET", base+"/v3/releases?module=corp-tools&limit=x", "", bare)
	// A module with no release is an empty page, as the Forge answers it: puppet fails on any other status.
	var none releases
	if r := mustDo(t, 200, "GET", base+"/v3/releases?module=corp-none", "", bare); !bytes.Contains(r.body, []byte(`"results":[]`)) {
		t.Errorf("no releases = %s", r.body)
	} else if r.json(t, &none); none.Pagination.Total != 0 || none.Pagination.Next != nil {
		t.Errorf("no releases = %+v", none)
	}
	mustDo(t, 404, "GET", base+"/v3/modules/corp-none", "", bare)
	mustDo(t, 404, "GET", base+"/v3/releases/corp-none-1.0.0", "", bare)

	// A release and a module, as r10k reads them.
	var one release
	mustDo(t, 200, "GET", base+"/v3/releases/corp-tools-1.0.0", "", bare).json(t, &one)
	if one.FileSHA256 != sum(m1) {
		t.Errorf("release = %+v", one)
	}
	mustDo(t, 404, "GET", base+"/v3/releases/corp-tools-3.0.0", "", bare)
	var mod struct {
		Slug    string  `json:"slug"`
		Current release `json:"current_release"`
		Owner   struct {
			Username string `json:"username"`
		} `json:"owner"`
		Releases []struct{ Version string } `json:"releases"`
	}
	mustDo(t, 200, "GET", base+"/v3/modules/corp-tools", "", bare).json(t, &mod)
	if mod.Slug != "corp-tools" || mod.Current.Version != "1.2.0-rc.1" || mod.Owner.Username != "corp" || len(mod.Releases) != 3 {
		t.Errorf("module = %+v", mod)
	}
	mustDo(t, 404, "GET", base+"/v3/modules/not_a_module", "", bare)

	// The remote: releases through every page (deleted and invalid ones left out), a file fetched once and checked.
	p1 = releases{}
	mustDo(t, 200, "GET", base+"/v3/releases?module=acme-net", "", bare).json(t, &p1)
	if p1.Pagination.Total != 2 || p1.Results[0].Version != "2.0.0" || p1.Results[1].Version != "1.0.0" {
		t.Errorf("remote releases = %+v", p1)
	}
	for range 2 {
		if r := mustDo(t, 200, "GET", base+p1.Results[0].FileURI, "", bare); !bytes.Equal(r.body, upArchive) {
			t.Error("remote module differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream file fetched %d times", hits.Load())
	}
	// The Forge ignores the owner's case and answers with the lowercase slug: so does the server.
	p1 = releases{}
	mustDo(t, 200, "GET", u+"/puppet/pup-remote/v3/releases?module=ACME-net", "", bare).json(t, &p1)
	if p1.Pagination.Total != 2 || p1.Results[0].Slug != "acme-net-2.0.0" {
		t.Errorf("remote releases of ACME-net = %+v", p1)
	}
	mustDo(t, 200, "GET", u+"/puppet/pup-remote/v3/releases/ACME-net-2.0.0", "", bare)
	if r := mustDo(t, 200, "GET", u+"/puppet/pup-remote/v3/files/Acme-net-2.0.0.tar.gz", "", bare); !bytes.Equal(r.body, upArchive) {
		t.Error("remote module of Acme-net differs")
	}
	mustDo(t, 502, "GET", u+"/puppet/pup-remote/v3/files/acme-bad-1.0.0.tar.gz", "", bare) // the SHA-256 differs
	mustDo(t, 404, "GET", u+"/puppet/pup-remote/v3/releases/acme-evil-1.0.0", "", bare)    // answered for another module
	mustDo(t, 404, "GET", u+"/puppet/pup-remote/v3/releases/acme-far-1.0.0", "", bare)     // a file off the upstream's host
	mustDo(t, 502, "GET", u+"/puppet/pup-remote/v3/releases?module=acme-away", "", bare)   // a page off the upstream's host
	mustDo(t, 404, "GET", base+"/v3/modules/acme-none", "", bare)

	// The upstream's corp-tools is never offered through the virtual repository.
	p1 = releases{}
	mustDo(t, 200, "GET", base+"/v3/releases?module=corp-tools", "", bare).json(t, &p1)
	if p1.Pagination.Total != 3 {
		t.Errorf("releases of the hosted module = %+v", p1)
	}
	mustDo(t, 404, "GET", base+"/v3/files/corp-tools-9.9.9.tar.gz", "", bare)
	mustDo(t, 200, "GET", u+"/puppet/pup-remote/v3/releases/corp-tools-9.9.9", "", bare) // the remote itself still has it

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"pupdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, u, "pupdev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"pup-dev","repositories":["puppets","pup-local","pup-remote"],
		"paths":["acme/**"],"grants":[{"user":"pupdev","actions":["read"]}]}`, admin)
	mustDo(t, 404, "GET", base+"/v3/modules/corp-tools", "", dev)
	mustDo(t, 200, "GET", base+"/v3/modules/acme-net", "", dev)
	mustDo(t, 403, "GET", base+"/v3/files/corp-tools-1.0.0.tar.gz", "", dev)
	mustDo(t, 403, "POST", base+"/v3/releases", jsonBody(puppetModule(t, "corp-tools", "2.0.0", nil, "")),
		map[string]string{"Authorization": dev["Authorization"], "Content-Type": "application/json"})

	// Delete.
	mustDo(t, 405, "DELETE", u+"/puppet/pup-remote/v3/releases/acme-net-2.0.0", "", bare)
	mustDo(t, 403, "DELETE", base+"/v3/releases/corp-tools-1.0.0", "", dev)
	mustDo(t, 204, "DELETE", base+"/v3/releases/corp-tools-1.0.0", "", bare)
	mustDo(t, 404, "GET", base+"/v3/releases/corp-tools-1.0.0", "", bare)
	mustDo(t, 405, "POST", u+"/puppet/pup-remote/v3/releases", jsonBody(m1), jsonHdr)

	// A local module published with another case of the owner still hides the remote's: one module, stored once.
	mustDo(t, 201, "POST", base+"/v3/releases", jsonBody(puppetModule(t, "Acme-net", "3.0.0", nil, "ours")), jsonHdr)
	for _, name := range []string{"acme-net", "ACME-net"} {
		p1 = releases{}
		mustDo(t, 200, "GET", base+"/v3/releases?module="+name, "", bare).json(t, &p1)
		if p1.Pagination.Total != 1 || p1.Results[0].Slug != "acme-net-3.0.0" {
			t.Errorf("releases of %s through the virtual repository = %+v", name, p1)
		}
	}
	mustDo(t, 404, "GET", base+"/v3/files/acme-net-2.0.0.tar.gz", "", bare)
	mustDo(t, 404, "GET", base+"/v3/releases/acme-net-1.0.0", "", bare)
	mustDo(t, 200, "GET", u+"/puppet/pup-local/v3/files/acme-net-3.0.0.tar.gz", "", bare)
}
