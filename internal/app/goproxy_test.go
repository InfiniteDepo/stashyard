// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"

	"golang.org/x/mod/module"
	modzip "golang.org/x/mod/zip"
)

// makeModZip builds a module zip as the go command does.
func makeModZip(t *testing.T, path, version string, files map[string]string) []byte {
	t.Helper()
	dir := t.TempDir()
	for name, body := range files {
		p := filepath.Join(dir, filepath.FromSlash(name))
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	var buf bytes.Buffer
	if err := modzip.CreateFromDir(&buf, module.Version{Path: path, Version: version}, dir); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// TestGoRepository covers the Go modules format through the GOPROXY protocol on two nodes: zip uploads checked as
// the go command checks them, version lists and @latest, a remote of a fake proxy (case-encoded paths, files
// fetched once across nodes, version queries passed through), the checksum database proxy, a virtual repository
// that keeps upstream versions of locally hosted modules out, and the vulnerability gate on zips only.
func TestGoRepository(t *testing.T) {
	upZip := makeModZip(t, "example.org/Up/lib", "v1.2.0", map[string]string{"go.mod": "module example.org/Up/lib\n", "lib.go": "package lib\n"})
	var zipHits, lookups atomic.Int32
	up := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/example.org/!up/lib/@v/list":
			_, _ = w.Write([]byte("v1.0.0\nv1.2.0\n"))
		case "/example.org/!up/lib/@v/v1.2.0.info", "/example.org/!up/lib/@latest":
			_, _ = w.Write([]byte(`{"Version":"v1.2.0","Time":"2026-01-01T00:00:00Z"}`))
		case "/example.org/!up/lib/@v/main.info":
			_, _ = w.Write([]byte(`{"Version":"v1.2.1-0.20260102000000-abcdefabcdef","Time":"2026-01-02T00:00:00Z"}`))
		case "/example.org/!up/lib/@v/v1.2.0.mod":
			_, _ = w.Write([]byte("module example.org/Up/lib\n"))
		case "/example.org/!up/lib/@v/v1.2.0.zip":
			zipHits.Add(1)
			_, _ = w.Write(upZip)
		case "/example.org/mine/@v/list":
			_, _ = w.Write([]byte("v9.0.0\n"))
		case "/example.org/mine/@v/v9.0.0.zip", "/example.org/mine/@v/v9.0.0.info", "/example.org/mine/@v/v9.0.0.mod":
			_, _ = w.Write([]byte("from the internet"))
		case "/lookup/example.org/!up/lib@v1.2.0":
			lookups.Add(1)
			_, _ = w.Write([]byte("123\nexample.org/Up/lib v1.2.0 h1:x=\n"))
		default:
			http.Error(w, "not found: "+r.URL.Path, http.StatusGone)
		}
	})))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"go-local","format":"go","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"go-proxy","format":"go","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`","fileHosts":["`+strings.TrimPrefix(up.URL, "http://")+`"]}}`)
	createRepo(t, a, `{"name":"gomods","format":"go","kind":"virtual","anonymousRead":true,"virtual":{"members":["go-local","go-proxy"]}}`)

	// Uploads.
	mine := makeModZip(t, "example.org/mine", "v1.0.0", map[string]string{"go.mod": "module example.org/mine\n\ngo 1.22\n", "mine.go": "package mine\n"})
	url := a + "/go/go-local/example.org/mine/@v/v1.0.0.zip"
	mustDo(t, 401, "PUT", url, string(mine), nil)
	mustDo(t, 405, "PUT", a+"/go/gomods/example.org/mine/@v/v1.0.0.zip", string(mine), admin)
	mustDo(t, 201, "PUT", url, string(mine), admin)
	mustDo(t, 201, "PUT", url, string(mine), admin) // the same zip again
	changed := makeModZip(t, "example.org/mine", "v1.0.0", map[string]string{"go.mod": "module example.org/mine\n", "x.go": "package mine\n"})
	mustDo(t, 409, "PUT", url, string(changed), admin)
	wrong := makeModZip(t, "example.org/mine", "v1.1.0", map[string]string{"go.mod": "module example.org/other\n"})
	mustDo(t, 400, "PUT", a+"/go/go-local/example.org/mine/@v/v1.1.0.zip", string(wrong), admin)
	mustDo(t, 400, "PUT", a+"/go/go-local/example.org/mine/@v/v1.1.0.zip", "not a zip", admin)
	mustDo(t, 400, "PUT", a+"/go/go-local/example.org/mine/@v/v2.0.0.zip", string(mine), admin)           // v2 needs a /v2 path
	mine11 := makeModZip(t, "example.org/mine", "v1.1.0", map[string]string{"mine.go": "package mine\n"}) // no go.mod
	mustDo(t, 201, "PUT", a+"/go/go-local/example.org/mine/@v/v1.1.0.zip", string(mine11), admin)

	// The protocol, on the other node, through the virtual repository.
	if r := mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/list", "", nil); string(r.body) != "v1.0.0\nv1.1.0\n" {
		t.Errorf("list = %q (the upstream's v9.0.0 of a locally hosted module must not appear)", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/v1.1.0.mod", "", nil); string(r.body) != "module example.org/mine\n" {
		t.Errorf("synthesized go.mod = %q", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/v1.0.0.zip", "", nil); !bytes.Equal(r.body, mine) {
		t.Error("zip differs")
	}
	if r := mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@latest", "", nil); !strings.Contains(string(r.body), `"Version":"v1.1.0"`) {
		t.Errorf("@latest = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/go/gomods/example.org/mine/@v/v9.0.0.zip", "", nil)
	mustDo(t, 200, "GET", b+"/go/go-proxy/example.org/mine/@v/v9.0.0.zip", "", nil)

	// The remote: case-encoded paths, fetched once across nodes.
	if r := mustDo(t, 200, "GET", a+"/go/gomods/example.org/!up/lib/@v/list", "", nil); string(r.body) != "v1.0.0\nv1.2.0\n" {
		t.Errorf("remote list = %q", r.body)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/go/gomods/example.org/!up/lib/@v/v1.2.0.zip", "", nil); !bytes.Equal(r.body, upZip) {
			t.Error("remote zip differs")
		}
	}
	if zipHits.Load() != 1 {
		t.Errorf("upstream zip fetched %d times", zipHits.Load())
	}
	mustDo(t, 200, "GET", a+"/go/gomods/example.org/!up/lib/@v/v1.2.0.mod", "", nil)
	if r := mustDo(t, 200, "GET", a+"/go/gomods/example.org/!up/lib/@v/main.info", "", nil); !strings.Contains(string(r.body), "v1.2.1-0.") {
		t.Errorf("version query = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", a+"/go/gomods/example.org/!up/lib/@latest", "", nil); !strings.Contains(string(r.body), "v1.2.0") {
		t.Errorf("remote @latest = %s", r.body)
	}
	mustDo(t, 404, "GET", a+"/go/gomods/example.org/!up/lib/@v/v9.9.9.info", "", nil)
	mustDo(t, 404, "GET", a+"/go/gomods/example.org/nothing/@v/list", "", nil)
	mustDo(t, 404, "GET", a+"/go/gomods/Example.org/x/@v/list", "", nil) // not case-encoded

	// The checksum database proxy: sum.golang.org, and databases in remote.fileHosts (here the fake upstream).
	sumdb := "/sumdb/" + strings.TrimPrefix(up.URL, "http://")
	mustDo(t, 200, "GET", a+"/go/gomods/sumdb/sum.golang.org/supported", "", nil)
	mustDo(t, 200, "GET", a+"/go/gomods"+sumdb+"/supported", "", nil)
	mustDo(t, 404, "GET", a+"/go/gomods/sumdb/sum.example.org/supported", "", nil)
	mustDo(t, 404, "GET", a+"/go/go-local/sumdb/sum.golang.org/supported", "", nil)
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/go/gomods"+sumdb+"/lookup/example.org/!up/lib@v1.2.0", "", nil); !strings.Contains(string(r.body), "h1:x=") {
			t.Errorf("lookup = %s", r.body)
		}
	}
	if lookups.Load() != 1 {
		t.Errorf("upstream lookup fetched %d times", lookups.Load())
	}
	mustDo(t, 404, "GET", a+"/go/gomods"+sumdb+"/lookup/../../etc", "", nil)

	// Checksum database data is public: any read grant in the virtual repository, even path-limited and with no
	// grant on the remote member, reaches it; anonymous callers need anonymous read.
	createRepo(t, a, `{"name":"go-proxy-priv","format":"go","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"go-priv","format":"go","kind":"virtual","virtual":{"members":["go-proxy-priv"]}}`)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"gus","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"gus-go","repositories":["go-priv"],"paths":["example.org/team/**"],
		"grants":[{"user":"gus","actions":["read"]}]}`, admin)
	gus := map[string]string{"Authorization": "Basic " + basic("gus", userPW)}
	mustDo(t, 200, "GET", b+"/go/go-priv/sumdb/sum.golang.org/supported", "", gus)
	mustDo(t, 401, "GET", b+"/go/go-priv/sumdb/sum.golang.org/supported", "", nil)

	// The vulnerability gate blocks zips, not the .mod files module graphs need.
	feed := osvZip(t, `{"id":"GO-2026-0001","aliases":["CVE-2026-4444"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in mine","database_specific":{"severity":"HIGH"},"affected":[{"package":`+
		`{"ecosystem":"Go","name":"example.org/mine"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=Go", string(feed), admin)
	if r := do(t, "GET", b+"/go/gomods/example.org/mine/@v/v1.0.0.zip", nil, nil); r.code != 403 || !strings.Contains(string(r.body), "CVE-2026-4444") {
		t.Errorf("vulnerable zip = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/v1.0.0.mod", "", nil)
	mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/v1.1.0.zip", "", nil)

	// Delete removes the version's files.
	mustDo(t, 405, "DELETE", a+"/go/gomods/example.org/mine/@v/v1.0.0.zip", "", admin)
	mustDo(t, 204, "DELETE", url, "", admin)
	if r := mustDo(t, 200, "GET", b+"/go/gomods/example.org/mine/@v/list", "", nil); string(r.body) != "v1.1.0\n" {
		t.Errorf("list after delete = %q", r.body)
	}
	mustDo(t, 404, "GET", b+"/go/gomods/example.org/mine/@v/v1.0.0.mod", "", nil)
}
