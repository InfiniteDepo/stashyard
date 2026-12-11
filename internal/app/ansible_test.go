// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// collection builds a collection archive as ansible-galaxy collection build does: MANIFEST.json at its root.
func collection(t *testing.T, ns, name, version string, deps map[string]string, extra string) []byte {
	t.Helper()
	m, _ := json.Marshal(map[string]any{"format": 1, "collection_info": map[string]any{"namespace": ns, "name": name,
		"version": version, "dependencies": deps}})
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, f := range []struct{ name, body string }{{"MANIFEST.json", string(m)}, {"README.md", extra}} {
		_ = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// galaxyPublish is ansible-galaxy's publish body: the archive base64-encoded (Python's email.mime), and its SHA-256.
func galaxyPublish(filename string, archive []byte, sha string) (string, string) {
	const boundary = "galaxy-boundary"
	enc := base64.StdEncoding.EncodeToString(archive)
	var lines []string
	for len(enc) > 76 {
		lines, enc = append(lines, enc[:76]), enc[76:]
	}
	lines = append(lines, enc)
	body := "--" + boundary + "\r\nContent-Disposition: form-data; name=\"sha256\"\r\n\r\n" + sha + "\r\n" +
		"--" + boundary + "\r\nContent-Type: application/octet-stream\r\nContent-Transfer-Encoding: base64\r\n" +
		"Content-Disposition: form-data; name=\"file\"; filename=\"" + filename + "\"\r\n\r\n" +
		strings.Join(lines, "\r\n") + "\r\n--" + boundary + "--\r\n"
	return body, "multipart/form-data; boundary=" + boundary
}

// TestAnsibleRepository covers ansible-galaxy's publish (base64 parts, the import task, a conflicting archive),
// version listings with their pagination links, version details and downloads through a virtual repository, a remote
// (versions read through every page behind a redirect, archives fetched once and checked against the upstream's
// SHA-256, refused answers), dependency confusion, a path-limited reader and deletes.
func TestAnsibleRepository(t *testing.T) {
	upArchive := collection(t, "acme", "net", "2.0.0", map[string]string{"acme.base": ">=1.0.0"}, "upstream")
	var hits atomic.Int32
	var up *httptest.Server
	detail := func(ns, name, v, sum, dl string, size int) string {
		return fmt.Sprintf(`{"version":%q,"namespace":{"name":%q},"collection":{"name":%q},"download_url":%q,`+
			`"artifact":{"filename":"x","sha256":%q,"size":%d},"metadata":{"dependencies":{"acme.base":">=1.0.0"}},"created_at":"2026-01-02T03:04:05Z"}`,
			v, ns, name, dl, sum, size)
	}
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v3/collections/acme/net/versions/":
			http.Redirect(w, r, "/api/v3/plugin/index/acme/net/versions/?"+r.URL.RawQuery, http.StatusFound)
		case "/api/v3/plugin/index/acme/net/versions/":
			if r.URL.Query().Get("offset") == "" {
				_, _ = fmt.Fprint(w, `{"meta":{"count":2},"links":{"next":"/api/v3/plugin/index/acme/net/versions/?limit=100&offset=1"},`+
					`"data":[{"version":"2.0.0","created_at":"2026-01-02T03:04:05Z"}]}`)
				return
			}
			_, _ = fmt.Fprint(w, `{"meta":{"count":2},"links":{"next":null},"data":[{"version":"1.0.0","created_at":"2026-01-01T00:00:00Z"},{"version":"nope"}]}`)
		case "/api/v3/collections/acme/net/versions/2.0.0/":
			_, _ = fmt.Fprint(w, detail("acme", "net", "2.0.0", sum(upArchive), up.URL+"/dl/acme-net-2.0.0.tar.gz", len(upArchive)))
		case "/dl/acme-net-2.0.0.tar.gz":
			hits.Add(1)
			_, _ = w.Write(upArchive)
		case "/api/v3/collections/acme/bad/versions/1.0.0/":
			_, _ = fmt.Fprint(w, detail("acme", "bad", "1.0.0", strings.Repeat("0", 64), up.URL+"/dl/acme-net-2.0.0.tar.gz", len(upArchive)))
		case "/api/v3/collections/acme/evil/versions/1.0.0/":
			_, _ = fmt.Fprint(w, detail("other", "evil", "1.0.0", sum(upArchive), up.URL+"/dl/x", 1))
		case "/api/v3/collections/acme/far/versions/1.0.0/":
			_, _ = fmt.Fprint(w, detail("acme", "far", "1.0.0", sum(upArchive), "https://cdn.example.org/far.tar.gz", 1))
		case "/api/v3/collections/corp/tools/versions/":
			// The upstream also has the locally hosted collection: never offered through the virtual repository.
			_, _ = fmt.Fprint(w, `{"links":{"next":null},"data":[{"version":"9.9.9"}]}`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"ans-local","format":"ansible","kind":"local"}`)
	createRepo(t, u, `{"name":"ans-remote","format":"ansible","kind":"remote","remote":{"url":"`+up.URL+`/api/"}}`)
	createRepo(t, u, `{"name":"ansibles","format":"ansible","kind":"virtual","virtual":{"members":["ans-local","ans-remote"],"defaultDeploy":"ans-local"}}`)
	base := u + "/ansible/ansibles"
	token := map[string]string{"Authorization": "Token " + strings.TrimPrefix(admin["Authorization"], "Bearer ")}

	var root struct {
		Versions map[string]string `json:"available_versions"`
	}
	for _, p := range []string{"/", "/api/", "/api"} {
		mustDo(t, 200, "GET", base+p, "", token).json(t, &root)
		if root.Versions["v3"] != "v3/" {
			t.Errorf("API root at %s = %+v", p, root)
		}
	}

	// Publish.
	a1 := collection(t, "corp", "tools", "1.0.0", nil, "one")
	a2 := collection(t, "corp", "tools", "1.1.0", map[string]string{"acme.net": ">=2.0.0"}, "two")
	publish := func(want int, filename string, archive []byte, sha string, hdr map[string]string) resp {
		t.Helper()
		body, ct := galaxyPublish(filename, archive, sha)
		h := map[string]string{"Content-Type": ct}
		for k, v := range hdr {
			h[k] = v
		}
		return mustDo(t, want, "POST", base+"/api/v3/artifacts/collections/", body, h)
	}
	publish(401, "corp-tools-1.0.0.tar.gz", a1, sum(a1), nil)
	var task struct {
		Task string `json:"task"`
	}
	publish(202, "corp-tools-1.0.0.tar.gz", a1, sum(a1), token).json(t, &task)
	publish(202, "corp-tools-1.0.0.tar.gz", a1, sum(a1), token) // a retried publish
	publish(409, "corp-tools-1.0.0.tar.gz", collection(t, "corp", "tools", "1.0.0", nil, "other"), "", token)
	publish(400, "corp-tools-1.0.0.tar.gz", a1, strings.Repeat("0", 64), token)
	publish(400, "corp-tools-9.0.0.tar.gz", a1, "", token) // named for another version
	if r := publish(400, "x.tar.gz", []byte("not an archive"), "", token); !strings.Contains(string(r.body), `"errors"`) {
		t.Errorf("an error not in the Galaxy form: %s", r.body)
	}
	publish(202, "corp-tools-1.1.0.tar.gz", a2, sum(a2), token)
	if !strings.HasPrefix(task.Task, base+"/api/v3/imports/collections/") {
		t.Fatalf("task = %q", task.Task)
	}
	var imp struct {
		State string `json:"state"`
	}
	mustDo(t, 200, "GET", task.Task, "", token).json(t, &imp)
	if imp.State != "completed" {
		t.Errorf("import = %+v", imp)
	}

	// The collection, its versions (paged as ansible-galaxy follows them) and a version's details.
	var col struct {
		Highest struct{ Version string } `json:"highest_version"`
	}
	mustDo(t, 200, "GET", base+"/api/v3/collections/corp/tools/", "", token).json(t, &col)
	if col.Highest.Version != "1.1.0" {
		t.Errorf("collection = %+v", col)
	}
	type page struct {
		Meta  struct{ Count int } `json:"meta"`
		Links struct {
			Next *string `json:"next"`
		} `json:"links"`
		Data []struct{ Version string } `json:"data"`
	}
	var p1, p2 page
	mustDo(t, 200, "GET", base+"/api/v3/collections/corp/tools/versions/?limit=1", "", token).json(t, &p1)
	if p1.Meta.Count != 2 || len(p1.Data) != 1 || p1.Data[0].Version != "1.1.0" || p1.Links.Next == nil {
		t.Fatalf("first page = %+v", p1)
	}
	mustDo(t, 200, "GET", u+*p1.Links.Next, "", token).json(t, &p2)
	if len(p2.Data) != 1 || p2.Data[0].Version != "1.0.0" || p2.Links.Next != nil {
		t.Errorf("second page = %+v", p2)
	}
	var v struct {
		DownloadURL string `json:"download_url"`
		Artifact    struct {
			SHA256 string `json:"sha256"`
		} `json:"artifact"`
		Namespace struct{ Name string } `json:"namespace"`
		Metadata  struct {
			Dependencies map[string]string `json:"dependencies"`
		} `json:"metadata"`
	}
	mustDo(t, 200, "GET", base+"/api/v3/collections/corp/tools/versions/1.1.0/", "", token).json(t, &v)
	if v.Artifact.SHA256 != sum(a2) || v.Namespace.Name != "corp" || v.Metadata.Dependencies["acme.net"] != ">=2.0.0" ||
		v.DownloadURL != base+"/download/corp-tools-1.1.0.tar.gz" {
		t.Errorf("version = %+v", v)
	}
	if r := mustDo(t, 200, "GET", v.DownloadURL, "", token); !bytes.Equal(r.body, a2) {
		t.Error("downloaded archive differs")
	}

	// The remote: versions through every page, an archive fetched once and checked.
	p1 = page{}
	mustDo(t, 200, "GET", base+"/api/v3/collections/acme/net/versions/", "", token).json(t, &p1)
	if p1.Meta.Count != 2 || p1.Data[0].Version != "2.0.0" || p1.Data[1].Version != "1.0.0" {
		t.Errorf("remote versions = %+v", p1)
	}
	v.DownloadURL = ""
	mustDo(t, 200, "GET", base+"/api/v3/collections/acme/net/versions/2.0.0/", "", token).json(t, &v)
	for range 2 {
		if r := mustDo(t, 200, "GET", v.DownloadURL, "", token); !bytes.Equal(r.body, upArchive) {
			t.Error("remote archive differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream archive fetched %d times", hits.Load())
	}
	mustDo(t, 502, "GET", u+"/ansible/ans-remote/download/acme-bad-1.0.0.tar.gz", "", token) // the SHA-256 differs
	mustDo(t, 502, "GET", u+"/ansible/ans-remote/api/v3/collections/acme/evil/versions/1.0.0/", "", token)
	mustDo(t, 502, "GET", u+"/ansible/ans-remote/download/acme-far-1.0.0.tar.gz", "", token) // not on the upstream's host
	mustDo(t, 404, "GET", base+"/api/v3/collections/acme/none/", "", token)

	// The upstream's corp.tools is never offered through the virtual repository.
	p1 = page{}
	mustDo(t, 200, "GET", base+"/api/v3/collections/corp/tools/versions/", "", token).json(t, &p1)
	if p1.Meta.Count != 2 {
		t.Errorf("versions of the hosted collection = %+v", p1)
	}
	mustDo(t, 404, "GET", base+"/download/corp-tools-9.9.9.tar.gz", "", token)

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"ansdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Token " + newKey(t, u, "ansdev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"ans-dev","repositories":["ansibles","ans-local","ans-remote"],
		"paths":["acme/**"],"grants":[{"user":"ansdev","actions":["read"]}]}`, admin)
	mustDo(t, 404, "GET", base+"/api/v3/collections/corp/tools/", "", dev)
	mustDo(t, 200, "GET", base+"/api/v3/collections/acme/net/", "", dev)
	mustDo(t, 403, "GET", base+"/download/corp-tools-1.0.0.tar.gz", "", dev)
	publish(403, "corp-tools-2.0.0.tar.gz", collection(t, "corp", "tools", "2.0.0", nil, ""), "", dev)

	// Delete.
	mustDo(t, 405, "DELETE", u+"/ansible/ans-remote/api/v3/collections/acme/net/versions/2.0.0/", "", token)
	mustDo(t, 204, "DELETE", base+"/api/v3/collections/corp/tools/versions/1.0.0/", "", token)
	mustDo(t, 404, "GET", base+"/api/v3/collections/corp/tools/versions/1.0.0/", "", token)
}
