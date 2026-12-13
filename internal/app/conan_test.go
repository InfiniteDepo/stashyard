// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"crypto/md5" //nolint:gosec // Conan revision hashes
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type conanRevisions struct {
	Reference string `json:"reference"`
	Revisions []struct {
		Revision string `json:"revision"`
		Time     string `json:"time"`
	} `json:"revisions"`
}

func (c conanRevisions) ids() []string {
	var out []string
	for _, r := range c.Revisions {
		out = append(out, r.Revision)
	}
	return out
}

// TestConanRepository covers Conan repositories on two nodes: ping and login, recipe and package uploads with
// revisions (latest, revision lists, file lists, package search, immutability), a remote of a fake Conan server
// (documents cached, files fetched once, a broken document never replacing the cached one), a virtual repository
// without remote revisions or search results of locally hosted recipes (also when nested), path-limited readers,
// and deletes.
func TestConanRepository(t *testing.T) {
	var fileHits atomic.Int32
	var broken atomic.Bool
	const r1 = "2026-01-01T00:00:00.000+0000"
	const r2 = "2026-01-02T00:00:00.000+0000"
	up := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/conans/zlib/1.0/_/_/revisions":
			if broken.Load() {
				_, _ = w.Write([]byte(`{"errors":[{"status":500}]}`))
				return
			}
			_, _ = w.Write([]byte(`{"reference":"zlib/1.0@_/_","revisions":[{"revision":"zrev1","time":"` + r1 + `"},{"revision":"zrev2","time":"` + r2 + `"}]}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/files":
			_, _ = w.Write([]byte(`{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/files/conanfile.py":
			fileHits.Add(1)
			_, _ = w.Write([]byte("from conan import ConanFile\n"))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/search":
			_, _ = w.Write([]byte(`{"zpkg":{"settings":{"os":"Linux"},"options":{},"requires":[]}}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/packages/zpkg/revisions":
			_, _ = w.Write([]byte(`{"reference":"zlib/1.0@_/_#zrev2:zpkg","revisions":[{"revision":"zprev","time":"` + r2 + `"}]}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/packages/zpkg/revisions/zprev/files":
			_, _ = w.Write([]byte(`{"files":{"conan_package.tgz":{},"conaninfo.txt":{},"conanmanifest.txt":{}}}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev2/packages/zpkg/revisions/zprev/files/conan_package.tgz":
			_, _ = w.Write([]byte("package bytes"))
		case "/v2/conans/hello/1.0/_/_/revisions", "/v2/conans/hello/9.0/_/_/revisions":
			// The upstream also has the locally hosted recipe: never offered through the virtual repository.
			_, _ = w.Write([]byte(`{"reference":"hello/9.0@_/_","revisions":[{"revision":"evil","time":"2030-01-01T00:00:00.000+0000"}]}`))
		case "/v2/conans/search":
			_, _ = w.Write([]byte(`{"results":["zlib/1.0@_/_","hello/9.0@_/_","Bad/1.0@_/_"]}`))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"conan-local","format":"conan","kind":"local"}`)
	createRepo(t, a, `{"name":"conan-remote","format":"conan","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	createRepo(t, a, `{"name":"conans","format":"conan","kind":"virtual","virtual":{"members":["conan-local","conan-remote"],"defaultDeploy":"conan-local"}}`)

	if r := mustDo(t, 200, "GET", b+"/conan/conans/v1/ping", "", nil); r.hdr.Get("X-Conan-Server-Capabilities") != "revisions" {
		t.Errorf("capabilities = %q", r.hdr.Get("X-Conan-Server-Capabilities"))
	}
	// Login: an API key is returned as the token; a password is refused.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"conandev","password":"`+userPW+`"}`, admin)
	key := newKey(t, a, "conandev")
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/users/authenticate", "", map[string]string{"Authorization": "Basic " + basic("conandev", key)}); string(r.body) != key {
		t.Errorf("authenticate = %q", r.body)
	}
	mustDo(t, 401, "GET", b+"/conan/conans/v2/users/authenticate", "", map[string]string{"Authorization": "Basic " + basic("conandev", userPW)})
	mustDo(t, 401, "GET", b+"/conan/conans/v2/users/authenticate", "", nil)
	mustDo(t, 200, "GET", b+"/conan/conans/v2/users/check_credentials", "", map[string]string{"Authorization": "Bearer " + key})
	mustDo(t, 401, "GET", b+"/conan/conans/v2/users/check_credentials", "", nil)

	// Uploads through the virtual repository: a revision exists once its manifest does.
	base := a + "/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1"
	mustDo(t, 401, "PUT", base+"/files/conanfile.py", "recipe", nil)
	mustDo(t, 201, "PUT", base+"/files/conanfile.py", "recipe", admin)
	mustDo(t, 404, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/latest", "", admin) // no manifest yet
	mustDo(t, 404, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/files/conanfile.py", "", admin)
	mustDo(t, 201, "PUT", base+"/files/conanmanifest.txt", "manifest 1", admin)
	mustDo(t, 201, "PUT", base+"/files/conanfile.py", "recipe", admin)       // the same file again
	mustDo(t, 409, "PUT", base+"/files/conanfile.py", "changed", admin)      // other content
	mustDo(t, 409, "PUT", base+"/files/extra.txt", "late", admin)            // a completed revision takes no new files
	mustDo(t, 404, "PUT", base+"/files/conanfile.py", "", map[string]string{ // a deploy by checksum alone
		"Authorization": "Bearer " + token, "X-Checksum-Deploy": "true", "X-Checksum-Sha1": strings.Repeat("0", 40)})
	mustDo(t, 404, "PUT", base+"/files/..%2Fx", "x", admin)
	mustDo(t, 404, "PUT", a+"/conan/conans/v2/conans/Hello/1.0/_/_/revisions/hrev1/files/conanfile.py", "x", admin) // names are lowercase
	pkg := base + "/packages/hpkg/revisions/hprev"
	mustDo(t, 201, "PUT", pkg+"/files/conaninfo.txt", "[settings]\nos=Linux\narch=x86_64\n[options]\nshared=False\n", admin)
	mustDo(t, 201, "PUT", pkg+"/files/conan_package.tgz", "binary", admin)
	mustDo(t, 201, "PUT", pkg+"/files/conanmanifest.txt", "pkg manifest", admin)
	time.Sleep(10 * time.Millisecond)
	base2 := a + "/conan/conan-local/v2/conans/hello/1.0/_/_/revisions/hrev2"
	mustDo(t, 201, "PUT", base2+"/files/conanfile.py", "recipe 2", admin)
	mustDo(t, 201, "PUT", base2+"/files/conanmanifest.txt", "manifest 2", admin)

	var latest struct{ Revision, Time string }
	mustDo(t, 200, "GET", b+"/conan/conan-local/v2/conans/hello/1.0/_/_/latest", "", admin).json(t, &latest)
	if latest.Revision != "hrev2" || !strings.HasSuffix(latest.Time, "+0000") {
		t.Errorf("latest = %+v", latest)
	}
	var revs conanRevisions
	mustDo(t, 200, "GET", b+"/conan/conan-local/v2/conans/hello/1.0/_/_/revisions", "", admin).json(t, &revs)
	if revs.Reference != "hello/1.0@_/_" || strings.Join(revs.ids(), ",") != "hrev2,hrev1" {
		t.Errorf("revisions = %+v", revs)
	}
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/files", "", admin); string(r.body) !=
		`{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}`+"\n" {
		t.Errorf("files = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/files/conanfile.py", "", admin); string(r.body) != "recipe" {
		t.Errorf("conanfile.py = %q", r.body)
	}
	var plat struct{ Revision string }
	mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/packages/hpkg/latest", "", admin).json(t, &plat)
	if plat.Revision != "hprev" {
		t.Errorf("package latest = %+v", plat)
	}
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/search", "", admin); !strings.Contains(string(r.body),
		`"hpkg":{"settings":{"arch":"x86_64","os":"Linux"},"options":{"shared":"False"},"requires":[]`) {
		t.Errorf("package search = %s", r.body)
	}
	mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/packages/hpkg/revisions/hprev/files/conan_package.tgz", "", admin)

	// The remote: documents cached, files fetched once, broken documents never replacing the cached copy.
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/revisions/zrev2/files/conanfile.py", "", admin); string(r.body) !=
			"from conan import ConanFile\n" {
			t.Errorf("remote conanfile.py = %q", r.body)
		}
	}
	if fileHits.Load() != 1 {
		t.Errorf("upstream file fetched %d times", fileHits.Load())
	}
	mustDo(t, 404, "GET", a+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/revisions/zrev2/files/other.py", "", admin) // not listed
	mustDo(t, 200, "GET", a+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/latest", "", admin).json(t, &latest)
	if latest.Revision != "zrev2" {
		t.Errorf("remote latest = %+v", latest)
	}
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	mustDo(t, 200, "GET", a+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/latest", "", admin).json(t, &latest)
	if latest.Revision != "zrev2" {
		t.Errorf("remote latest after a broken upstream document = %+v", latest)
	}
	broken.Store(false)
	mustDo(t, 200, "GET", b+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/revisions/zrev2/packages/zpkg/revisions/zprev/files/conan_package.tgz", "", admin)
	if r := mustDo(t, 200, "GET", b+"/conan/conan-remote/v2/conans/zlib/1.0/_/_/revisions/zrev2/search", "", admin); !strings.Contains(string(r.body), `"zpkg"`) {
		t.Errorf("remote package search = %s", r.body)
	}

	// The virtual repository: locals and remote merged, without the upstream's revisions or search results of the
	// locally hosted recipe, also through a nested virtual repository.
	createRepo(t, a, `{"name":"conan-inner","format":"conan","kind":"virtual","virtual":{"members":["conan-remote"]}}`)
	createRepo(t, a, `{"name":"conan-outer","format":"conan","kind":"virtual","virtual":{"members":["conan-local","conan-inner"]}}`)
	for _, v := range []string{"conans", "conan-outer"} {
		revs = conanRevisions{}
		mustDo(t, 200, "GET", b+"/conan/"+v+"/v2/conans/hello/1.0/_/_/revisions", "", admin).json(t, &revs)
		if strings.Join(revs.ids(), ",") != "hrev2,hrev1" {
			t.Errorf("%s revisions (the upstream's evil must not appear) = %+v", v, revs)
		}
		mustDo(t, 404, "GET", b+"/conan/"+v+"/v2/conans/hello/9.0/_/_/latest", "", admin)
		mustDo(t, 404, "GET", b+"/conan/"+v+"/v2/conans/hello/1.0/_/_/revisions/evil/files", "", admin)
		if r := mustDo(t, 200, "GET", b+"/conan/"+v+"/v2/conans/search?q=*", "", admin); string(r.body) !=
			`{"results":["hello/1.0@_/_","zlib/1.0@_/_"]}`+"\n" {
			t.Errorf("%s search = %s", v, r.body)
		}
		mustDo(t, 200, "GET", b+"/conan/"+v+"/v2/conans/zlib/1.0/_/_/revisions/zrev2/files/conanfile.py", "", admin)
	}
	mustDo(t, 200, "GET", b+"/conan/conan-inner/v2/conans/hello/9.0/_/_/latest", "", admin) // the upstream's own
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/search?q=hel*", "", admin); string(r.body) != `{"results":["hello/1.0@_/_"]}`+"\n" {
		t.Errorf("search hel* = %s", r.body)
	}

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"conan-dev","repositories":["conans","conan-local","conan-remote"],
		"paths":["zlib/**"],"grants":[{"user":"conandev","actions":["read"]}]}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + key}
	if r := mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/search?q=*", "", dev); string(r.body) != `{"results":["zlib/1.0@_/_"]}`+"\n" {
		t.Errorf("path-limited search = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/latest", "", dev)
	mustDo(t, 403, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/files/conanfile.py", "", dev)
	mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/zlib/1.0/_/_/latest", "", dev)

	// Deletes: a package revision, a recipe revision, then the reference.
	mustDo(t, 401, "DELETE", base+"/packages/hpkg/revisions/hprev", "", nil)
	mustDo(t, 200, "DELETE", base+"/packages/hpkg/revisions/hprev", "", admin)
	mustDo(t, 404, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/revisions/hrev1/packages/hpkg/latest", "", admin)
	mustDo(t, 200, "DELETE", base, "", admin)
	mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/1.0/_/_/latest", "", admin).json(t, &latest)
	if latest.Revision != "hrev2" {
		t.Errorf("latest after deleting hrev1 = %+v", latest)
	}
	mustDo(t, 200, "DELETE", a+"/conan/conans/v2/conans/hello/1.0/_/_", "", admin)
	mustDo(t, 404, "DELETE", a+"/conan/conans/v2/conans/hello/1.0/_/_", "", admin)
	mustDo(t, 405, "DELETE", a+"/conan/conan-remote/v2/conans/zlib/1.0/_/_", "", admin)
	// With the recipe gone from the local repository, the upstream's is offered again.
	mustDo(t, 200, "GET", b+"/conan/conans/v2/conans/hello/9.0/_/_/latest", "", admin)
}

// TestConanRemoteChecks covers an upstream file list that lacks the manifest (cached for the metadata TTL only,
// never for good) and the MD5 check of a hash-mode revision's manifest.
func TestConanRemoteChecks(t *testing.T) {
	var complete atomic.Bool
	const manifest = "1700000000\nconanfile.py: 5e0fc6193591c8f6055fd4a97445a4f1\nconandata.yml: 0548419b4d47b41d49d9bd609fc0c113\n"
	// A hash-mode revision is the MD5 of the sorted file lines, without the timestamp.
	good := fmt.Sprintf("%x", md5.Sum([]byte("conandata.yml: 0548419b4d47b41d49d9bd609fc0c113\nconanfile.py: 5e0fc6193591c8f6055fd4a97445a4f1\n")))
	bad := fmt.Sprintf("%x", md5.Sum([]byte(manifest)))
	up := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v2/conans/zlib/1.0/_/_/revisions/zrev1/files":
			if complete.Load() {
				_, _ = w.Write([]byte(`{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}`))
				return
			}
			_, _ = w.Write([]byte(`{"files":{"conanfile.py":{}}}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/" + good + "/files", "/v2/conans/zlib/1.0/_/_/revisions/" + bad + "/files":
			_, _ = w.Write([]byte(`{"files":{"conanfile.py":{},"conanmanifest.txt":{}}}`))
		case "/v2/conans/zlib/1.0/_/_/revisions/" + good + "/files/conanmanifest.txt",
			"/v2/conans/zlib/1.0/_/_/revisions/" + bad + "/files/conanmanifest.txt":
			_, _ = w.Write([]byte(manifest))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()

	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"conan-remote","format":"conan","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	rev := a + "/conan/conan-remote/v2/conans/zlib/1.0/_/_/revisions/"

	if r := mustDo(t, 200, "GET", rev+"zrev1/files", "", admin); strings.Contains(string(r.body), "conanmanifest.txt") {
		t.Errorf("partial file list = %s", r.body)
	}
	complete.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if r := mustDo(t, 200, "GET", rev+"zrev1/files", "", admin); !strings.Contains(string(r.body), "conanmanifest.txt") {
		t.Errorf("file list after the upstream completed the revision = %s", r.body)
	}

	if r := mustDo(t, 200, "GET", rev+good+"/files/conanmanifest.txt", "", admin); string(r.body) != manifest {
		t.Errorf("manifest = %q", r.body)
	}
	mustDo(t, 502, "GET", rev+bad+"/files/conanmanifest.txt", "", admin) // the manifest does not match its revision
	mustDo(t, 502, "GET", rev+bad+"/files/conanmanifest.txt", "", admin) // and was not kept
}
