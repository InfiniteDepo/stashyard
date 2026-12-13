// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// pypiUpload builds twine's upload form for one file.
func pypiUpload(t *testing.T, name, version, file string, content []byte, extra map[string]string) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fields := map[string]string{":action": "file_upload", "protocol_version": "1", "name": name, "version": version,
		"metadata_version": "2.1", "summary": "test package " + name, "requires_python": ">=3.8",
		"sha256_digest": sum(content)}
	for k, v := range extra {
		fields[k] = v
	}
	for k, v := range fields {
		if v != "" {
			_ = mw.WriteField(k, v)
		}
	}
	fw, err := mw.CreateFormFile("content", file)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(content)
	_ = mw.Close()
	return buf.String(), mw.FormDataContentType()
}

type simpleJSON struct {
	Name  string `json:"name"`
	Files []struct {
		Filename       string            `json:"filename"`
		URL            string            `json:"url"`
		Hashes         map[string]string `json:"hashes"`
		RequiresPython string            `json:"requires-python"`
		Yanked         any               `json:"yanked"`
	} `json:"files"`
	Versions []string `json:"versions"`
}

const simpleAccept = "application/vnd.pypi.simple.v1+json"

// TestPypiRepository covers the PyPI format through its HTTP protocol on two nodes: twine uploads with digest
// checks, the simple API in HTML and JSON, the JSON API, a remote of a fake index (JSON and HTML pages, files on
// another host, sha256 verification), a virtual repository that keeps upstream files of locally hosted projects
// out, and the vulnerability gate.
func TestPypiRepository(t *testing.T) {
	wheel := []byte("requests 2.0 wheel")
	var fileHits atomic.Int32
	files := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/f/requests-2.0-py3-none-any.whl":
			fileHits.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Error("upstream credentials sent to another host")
			}
			_, _ = w.Write(wheel)
		case "/f/requests-2.1-py3-none-any.whl":
			_, _ = w.Write([]byte("tampered"))
		case "/f/private_lib-9.0-py3-none-any.whl", "/f/nohash-1.0.tar.gz":
			_, _ = w.Write([]byte("from the internet"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer files.Close()
	index := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/simple/requests/":
			w.Header().Set("Content-Type", simpleAccept)
			_ = json.NewEncoder(w).Encode(map[string]any{"meta": map[string]string{"api-version": "1.0"}, "name": "requests",
				"files": []map[string]any{
					{"filename": "requests-2.0-py3-none-any.whl", "url": files.URL + "/f/requests-2.0-py3-none-any.whl",
						"hashes": map[string]string{"sha256": sum(wheel)}, "requires-python": ">=3.7", "upload-time": "2020-01-01T00:00:00Z"},
					{"filename": "requests-2.1-py3-none-any.whl", "url": files.URL + "/f/requests-2.1-py3-none-any.whl",
						"hashes": map[string]string{"sha256": sum([]byte("the real 2.1"))}, "yanked": "broken"},
				}})
		case "/simple/nohash/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<a href="` + files.URL + `/f/nohash-1.0.tar.gz">nohash-1.0.tar.gz</a>` +
				`<a href="http://192.0.2.1/f/nohash-1.1.tar.gz#sha256=` + sum([]byte("x")) + `">nohash-1.1.tar.gz</a>`))
		case "/simple/private-lib/":
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte(`<html><body><a href="` + files.URL + `/f/private_lib-9.0-py3-none-any.whl#sha256=` +
				sum([]byte("from the internet")) + `" data-requires-python="&gt;=3.6">private_lib-9.0-py3-none-any.whl</a></body></html>`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer index.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"py-local","format":"pypi","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"pypi-org","format":"pypi","kind":"remote","anonymousRead":true,
		"remote":{"url":"`+index.URL+`","username":"u","password":"p","fileHosts":["`+strings.TrimPrefix(files.URL, "http://")+`"]}}`)
	createRepo(t, a, `{"name":"py","format":"pypi","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["py-local","pypi-org"],"defaultDeploy":"py-local"}}`)

	// Upload through the virtual repository as twine does.
	sdist := []byte("my-lib 1.0 sdist")
	body, ct := pypiUpload(t, "My_Lib", "1.0", "my_lib-1.0.tar.gz", sdist, nil)
	mustDo(t, 401, "POST", a+"/pypi/py/", body, map[string]string{"Content-Type": ct})
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"pia","password":"`+userPW+`"}`, admin)
	pia := map[string]string{"Authorization": "Basic " + basic("pia", userPW)}
	mustDo(t, 403, "POST", a+"/pypi/py/", body, with(pia, "Content-Type", ct)) // reading is not deploying
	mustDo(t, 200, "POST", a+"/pypi/py/legacy/", body, with(admin, "Content-Type", ct))
	mustDo(t, 200, "POST", b+"/pypi/py-local/", body, with(admin, "Content-Type", ct)) // the same file again
	body, ct = pypiUpload(t, "my-lib", "1.0", "my_lib-1.0.tar.gz", []byte("changed"), nil)
	if r := do(t, "POST", b+"/pypi/py-local/", strings.NewReader(body), with(admin, "Content-Type", ct)); r.code != 409 ||
		!strings.Contains(string(r.body), "File already exists") {
		t.Errorf("re-upload = %d %s", r.code, r.body)
	}
	body, ct = pypiUpload(t, "my-lib", "1.1", "my_lib-1.1-py3-none-any.whl", []byte("whl"), map[string]string{"sha256_digest": sum([]byte("x"))})
	mustDo(t, 400, "POST", a+"/pypi/py-local/", body, with(admin, "Content-Type", ct))
	body, ct = pypiUpload(t, "my-lib", "1.1", "other-1.1-py3-none-any.whl", []byte("whl"), nil)
	mustDo(t, 400, "POST", a+"/pypi/py-local/", body, with(admin, "Content-Type", ct))
	// Versions are compared and recorded in their PEP 440 normal form; others are refused.
	body, ct = pypiUpload(t, "my-lib", "1.2.0-RC1", "my_lib-1.2.0rc1.tar.gz", []byte("rc"), nil)
	mustDo(t, 200, "POST", a+"/pypi/py-local/", body, with(admin, "Content-Type", ct))
	body, ct = pypiUpload(t, "my-lib", "1_0x", "my_lib-1_0x.tar.gz", []byte("odd"), nil)
	mustDo(t, 400, "POST", a+"/pypi/py-local/", body, with(admin, "Content-Type", ct))
	mustDo(t, 204, "DELETE", a+"/pypi/py-local/packages/my-lib/my_lib-1.2.0rc1.tar.gz", "", admin)
	whl := []byte("my-lib 1.1 wheel")
	body, ct = pypiUpload(t, "my-lib", "1.1", "my_lib-1.1-py3-none-any.whl", whl, nil)
	mustDo(t, 200, "POST", a+"/pypi/py-local/", body, with(admin, "Content-Type", ct))

	// The simple API, in both forms, on the other node; names are normalized.
	r := mustDo(t, 200, "GET", b+"/pypi/py/simple/my-lib/", "", nil)
	if html := string(r.body); !strings.Contains(html, `/pypi/py/packages/my-lib/my_lib-1.0.tar.gz#sha256=`+sum(sdist)) ||
		!strings.Contains(html, `data-requires-python="&gt;=3.8"`) || r.hdr.Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("simple HTML = %s", html)
	}
	if r := do(t, "GET", b+"/pypi/py/simple/My_Lib/", nil, nil); r.code != 200 || !strings.Contains(string(r.body), "Links for my-lib") {
		t.Errorf("non-normalized name (redirected) = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", b+"/pypi/py/simple/My_Lib", nil, nil); r.code != 200 || !strings.Contains(string(r.body), "Links for my-lib") {
		t.Errorf("non-normalized name without a slash (redirected) = %d %s", r.code, r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/pypi/py/simple/my-lib/?format=application/vnd.pypi.simple.v1+json", "", nil); !strings.HasPrefix(string(r.body), "{") ||
		!strings.Contains(r.hdr.Get("Vary"), "Accept") {
		t.Errorf("?format= with an unescaped + = %s (Vary %q)", r.body, r.hdr.Get("Vary"))
	}
	var sj simpleJSON
	mustDo(t, 200, "GET", b+"/pypi/py/simple/my-lib/", "", map[string]string{"Accept": simpleAccept}).json(t, &sj)
	if sj.Name != "my-lib" || len(sj.Files) != 2 || strings.Join(sj.Versions, ",") != "1.0,1.1" ||
		sj.Files[1].Hashes["sha256"] != sum(whl) {
		t.Errorf("simple JSON = %+v", sj)
	}
	if r := mustDo(t, 200, "GET", sj.Files[1].URL, "", nil); !bytes.Equal(r.body, whl) {
		t.Error("wheel content differs")
	}
	if r := mustDo(t, 200, "GET", b+"/pypi/py/simple/", "", nil); !strings.Contains(string(r.body), `href="my-lib/"`) {
		t.Errorf("project list = %s", r.body)
	}
	var api struct {
		Info struct {
			Name, Version, Summary string
		}
		Releases map[string][]struct{ Filename string }
		URLs     []struct{ Filename string } `json:"urls"`
	}
	mustDo(t, 200, "GET", b+"/pypi/py/pypi/My.Lib/json", "", nil).json(t, &api)
	if api.Info.Version != "1.1" || api.Info.Summary != "test package my-lib" || len(api.Releases) != 2 ||
		len(api.URLs) != 1 || api.URLs[0].Filename != "my_lib-1.1-py3-none-any.whl" {
		t.Errorf("JSON API = %+v", api)
	}
	mustDo(t, 404, "GET", b+"/pypi/py/pypi/my-lib/9.9/json", "", nil)

	// The remote: JSON and HTML pages, files on another host fetched once and verified.
	mustDo(t, 200, "GET", a+"/pypi/py/simple/requests/", "", map[string]string{"Accept": simpleAccept}).json(t, &sj)
	if len(sj.Files) != 2 || sj.Files[0].RequiresPython != ">=3.7" || sj.Files[1].Yanked != "broken" ||
		!strings.HasPrefix(sj.Files[0].URL, a+"/pypi/py/packages/requests/") {
		t.Errorf("remote simple JSON = %+v", sj)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/pypi/py/packages/requests/requests-2.0-py3-none-any.whl", "", nil); !bytes.Equal(r.body, wheel) {
			t.Error("remote wheel differs")
		}
	}
	if fileHits.Load() != 1 {
		t.Errorf("upstream file fetched %d times", fileHits.Load())
	}
	mustDo(t, 502, "GET", a+"/pypi/pypi-org/packages/requests/requests-2.1-py3-none-any.whl", "", nil)
	// Files on other hosts need a sha256, and only hosts in remote.fileHosts are contacted.
	mustDo(t, 502, "GET", a+"/pypi/pypi-org/packages/nohash/nohash-1.0.tar.gz", "", nil)
	mustDo(t, 502, "GET", a+"/pypi/pypi-org/packages/nohash/nohash-1.1.tar.gz", "", nil)
	mustDo(t, 404, "GET", a+"/pypi/py/packages/requests/requests-9.9-py3-none-any.whl", "", nil)

	// A locally hosted project hides the upstream's files of the same name.
	mustDo(t, 200, "GET", a+"/pypi/pypi-org/simple/private-lib/", "", nil)
	body, ct = pypiUpload(t, "private-lib", "1.0", "private_lib-1.0.tar.gz", []byte("ours"), nil)
	mustDo(t, 200, "POST", a+"/pypi/py/", body, with(admin, "Content-Type", ct))
	mustDo(t, 200, "GET", a+"/pypi/py/simple/private-lib/", "", map[string]string{"Accept": simpleAccept}).json(t, &sj)
	if len(sj.Files) != 1 || sj.Files[0].Filename != "private_lib-1.0.tar.gz" {
		t.Errorf("virtual merged upstream files into a local project: %+v", sj)
	}
	mustDo(t, 404, "GET", a+"/pypi/py/packages/private-lib/private_lib-9.0-py3-none-any.whl", "", nil)
	mustDo(t, 200, "GET", a+"/pypi/pypi-org/packages/private-lib/private_lib-9.0-py3-none-any.whl", "", nil)

	// The project list shows only what the caller may read in each member.
	createRepo(t, a, `{"name":"py-team","format":"pypi","kind":"local"}`)
	createRepo(t, a, `{"name":"py-priv","format":"pypi","kind":"virtual","virtual":{"members":["py-team"]}}`)
	for _, p := range []string{"my-lib", "private-lib"} {
		body, ct = pypiUpload(t, p, "1.0", strings.ReplaceAll(p, "-", "_")+"-1.0.tar.gz", []byte(p), nil)
		mustDo(t, 200, "POST", a+"/pypi/py-team/", body, with(admin, "Content-Type", ct))
	}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"pia-virtual","repositories":["py-priv"],
		"grants":[{"user":"pia","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"pia-my-lib","repositories":["py-team"],"paths":["my-lib/**"],
		"grants":[{"user":"pia","actions":["read"]}]}`, admin)
	if r := mustDo(t, 200, "GET", b+"/pypi/py-priv/simple/", "", pia); !strings.Contains(string(r.body), "my-lib") ||
		strings.Contains(string(r.body), "private-lib") {
		t.Errorf("project list with path-limited read = %s", r.body)
	}

	// The vulnerability gate.
	feed := osvZip(t, `{"id":"PYSEC-0000-1","aliases":["CVE-2026-2222"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in my-lib","database_specific":{"severity":"HIGH"},"affected":[{"package":`+
		`{"ecosystem":"PyPI","name":"my-lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=PyPI", string(feed), admin)
	if r := do(t, "GET", b+"/pypi/py/packages/my-lib/my_lib-1.0.tar.gz", nil, nil); r.code != 403 ||
		!strings.Contains(string(r.body), "CVE-2026-2222") {
		t.Errorf("vulnerable sdist = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/pypi/py/packages/my-lib/my_lib-1.1-py3-none-any.whl", "", nil)

	// Delete needs the local repository.
	mustDo(t, 405, "DELETE", a+"/pypi/py/packages/my-lib/my_lib-1.0.tar.gz", "", admin)
	mustDo(t, 204, "DELETE", a+"/pypi/py-local/packages/my-lib/my_lib-1.0.tar.gz", "", admin)
	mustDo(t, 200, "GET", b+"/pypi/py/simple/my-lib/", "", map[string]string{"Accept": simpleAccept}).json(t, &sj)
	if len(sj.Files) != 1 {
		t.Errorf("after delete = %+v", sj)
	}
}
