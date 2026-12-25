// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// bazelArchive builds a module's source archive as git archive makes it: <top>/MODULE.bazel and a BUILD file, or
// the files at the top when top is empty.
func bazelArchive(t *testing.T, top, module string, extra ...*tar.Header) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	prefix := ""
	if top != "" {
		prefix = top + "/"
		_ = tw.WriteHeader(&tar.Header{Name: prefix, Mode: 0o755, Typeflag: tar.TypeDir})
	}
	for _, f := range []struct{ name, body string }{{"MODULE.bazel", module}, {"BUILD.bazel", "exports_files([\"x\"])\n"}} {
		_ = tw.WriteHeader(&tar.Header{Name: prefix + f.name, Mode: 0o644, Size: int64(len(f.body)), Typeflag: tar.TypeReg})
		_, _ = tw.Write([]byte(f.body))
	}
	for _, h := range extra {
		_ = tw.WriteHeader(h)
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

func sri(b []byte) string {
	s := sha256.Sum256(b)
	return "sha256-" + base64.StdEncoding.EncodeToString(s[:])
}

// TestBazelRegistry covers publishing (the file itself and multipart, a retried and a conflicting publish, refused
// archives), the registry files Bazel reads (bazel_registry.json, metadata.json, MODULE.bazel, source.json), a
// remote (metadata cached, registry files and patches cached, an archive fetched once through the server and
// checked against source.json's integrity, archives on other hosts left where they are, refused answers), a
// virtual repository's merged versions, dependency confusion, a path-limited reader, and deletes.
func TestBazelRegistry(t *testing.T) {
	upArchive := bazelArchive(t, "rules_up-1.0.0", "module(name = \"rules_up\", version = \"1.0.0\")\n")
	patch := []byte("--- a/BUILD.bazel\n+++ b/BUILD.bazel\n")
	var hits atomic.Int32
	var up *httptest.Server
	src := func(w http.ResponseWriter, v map[string]any) { _ = json.NewEncoder(w).Encode(v) }
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/modules/rules_up/metadata.json":
			_, _ = w.Write([]byte(`{"homepage":"https://example.org/rules_up","maintainers":[{"name":"Corp"}],
				"versions":["1.0.0","0.9.0","bad version"],"yanked_versions":{"0.9.0":"broken"}}`))
		case "/modules/rules_up/1.0.0/MODULE.bazel":
			_, _ = w.Write([]byte("module(name = \"rules_up\", version = \"1.0.0\")\n"))
		case "/modules/rules_up/1.0.0/source.json":
			src(w, map[string]any{"url": up.URL + "/archives/rules_up-1.0.0.tar.gz", "integrity": sri(upArchive),
				"strip_prefix": "rules_up-1.0.0", "mirror_urls": []string{"https://mirror.example.org/x.tar.gz"},
				"patches": map[string]string{"fix.patch": sri(patch), "bad.patch": sri([]byte("x"))}, "patch_strip": 1})
		case "/modules/rules_up/1.0.0/patches/fix.patch":
			_, _ = w.Write(patch)
		case "/modules/rules_up/1.0.0/patches/bad.patch":
			_, _ = w.Write([]byte("not it"))
		case "/archives/rules_up-1.0.0.tar.gz":
			hits.Add(1)
			_, _ = w.Write(upArchive)
		case "/modules/acme_bad/metadata.json", "/modules/acme_far/metadata.json", "/modules/acme_git/metadata.json",
			"/modules/corp_tools/metadata.json":
			_, _ = w.Write([]byte(`{"versions":["1.0.0","9.9.9"]}`))
		case "/modules/acme_bad/1.0.0/source.json":
			src(w, map[string]any{"url": up.URL + "/archives/rules_up-1.0.0.tar.gz", "integrity": sri([]byte("other"))})
		case "/modules/acme_far/1.0.0/source.json":
			src(w, map[string]any{"url": "https://cdn.example.org/acme_far.tar.gz", "integrity": sri(upArchive)})
		case "/modules/acme_git/1.0.0/source.json":
			src(w, map[string]any{"type": "git_repository", "remote": "https://example.org/acme_git.git", "commit": "abc"})
		case "/modules/corp_tools/9.9.9/MODULE.bazel":
			_, _ = w.Write([]byte("module(name = \"corp_tools\", version = \"9.9.9\")\n"))
		case "/modules/broken/metadata.json":
			_, _ = w.Write([]byte(`{"versions":"1.0.0"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"bazel-local","format":"bazel","kind":"local"}`)
	createRepo(t, u, `{"name":"bazel-secret","format":"bazel","kind":"local"}`)
	createRepo(t, u, `{"name":"bazel-remote","format":"bazel","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"bazels","format":"bazel","kind":"virtual","virtual":{"members":["bazel-local","bazel-secret","bazel-remote"],"defaultDeploy":"bazel-local"}}`)
	base := u + "/bazel/bazels"

	// Publish: the file itself, or multipart.
	v1 := bazelArchive(t, "corp_tools-1.0.0", "# corp tools\nmodule(\n    name = \"corp_tools\",\n    version = '1.0.0',\n    compatibility_level = 1,\n)\nbazel_dep(name = \"rules_up\", version = \"1.0.0\")\n")
	v2 := bazelArchive(t, "", `module(name = "corp_tools", version = "1.10.0")`)
	mustDo(t, 401, "POST", base+"/api/modules", string(v1), nil)
	var pub struct {
		Module, Version, Source, Integrity string
	}
	mustDo(t, 201, "POST", base+"/api/modules", string(v1), admin).json(t, &pub)
	if pub.Module != "corp_tools" || pub.Version != "1.0.0" || pub.Integrity != sri(v1) {
		t.Errorf("publish = %+v", pub)
	}
	mustDo(t, 201, "POST", base+"/api/modules", string(v1), admin) // a retried publish
	mustDo(t, 409, "POST", base+"/api/modules", string(bazelArchive(t, "x", `module(name = "corp_tools", version = "1.0.0")`)), admin)
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	fw, _ := mw.CreateFormFile("file", "corp_tools-1.10.0.tar.gz")
	_, _ = fw.Write(v2)
	_ = mw.Close()
	mustDo(t, 201, "POST", base+"/api/modules", mp.String(), map[string]string{"Authorization": admin["Authorization"], "Content-Type": mw.FormDataContentType()})
	mustDo(t, 201, "POST", u+"/bazel/bazel-secret/api/modules", string(bazelArchive(t, "", `module(name = "secret_mod", version = "1.0")`)), admin)
	for _, bad := range [][]byte{
		[]byte("not an archive"),
		bazelArchive(t, "x", `module(name = "corp_tools")`),                                                  // no version
		bazelArchive(t, "x", `module(name = "Corp", version = "1.0")`),                                       // not a module name
		bazelArchive(t, "x", `bazel_dep(name = "corp_tools", version = "1.0")`),                              // no module()
		bazelArchive(t, "x", "module(name = \"a\", version = \"1\")\nmodule(name = \"a\", version = \"1\")"), // twice
		bazelArchive(t, "x", `module(name = "a", version = "1"`),                                             // not closed
		bazelArchive(t, "x", `module(name = "a", version = "1")`, &tar.Header{Name: "other/f", Typeflag: tar.TypeReg}),
		bazelArchive(t, "x", `module(name = "a", version = "1")`, &tar.Header{Name: "MODULE.bazel", Typeflag: tar.TypeReg}),
		bazelArchive(t, "x", `module(name = "a", version = "1")`, &tar.Header{Name: "y/MODULE.bazel", Linkname: "/etc/passwd", Typeflag: tar.TypeSymlink}),
	} {
		mustDo(t, 400, "POST", base+"/api/modules", string(bad), admin)
	}
	mustDo(t, 405, "POST", u+"/bazel/bazel-remote/api/modules", string(v1), admin)

	// The registry files, as Bazel reads them.
	if r := mustDo(t, 200, "GET", base+"/bazel_registry.json", "", admin); string(r.body) != "{\"mirrors\":[]}\n" {
		t.Errorf("bazel_registry.json = %s", r.body)
	}
	mustDo(t, 401, "GET", base+"/bazel_registry.json", "", nil)
	var md struct {
		Homepage string            `json:"homepage"`
		Versions []string          `json:"versions"`
		Yanked   map[string]string `json:"yanked_versions"`
	}
	mustDo(t, 200, "GET", base+"/modules/corp_tools/metadata.json", "", admin).json(t, &md)
	if strings.Join(md.Versions, " ") != "1.0.0 1.10.0" || md.Yanked == nil {
		t.Errorf("metadata.json = %+v", md)
	}
	if r := mustDo(t, 200, "GET", base+"/modules/corp_tools/1.0.0/MODULE.bazel", "", admin); !strings.Contains(string(r.body), "compatibility_level = 1") {
		t.Errorf("MODULE.bazel = %s", r.body)
	}
	var s map[string]any
	s = nil
	mustDo(t, 200, "GET", base+"/modules/corp_tools/1.0.0/source.json", "", admin).json(t, &s)
	if s["url"] != base+"/files/corp_tools/1.0.0/corp_tools-1.0.0.tar.gz" || s["integrity"] != sri(v1) || s["strip_prefix"] != "corp_tools-1.0.0" {
		t.Errorf("source.json = %v", s)
	}
	if r := mustDo(t, 200, "GET", s["url"].(string), "", admin); !bytes.Equal(r.body, v1) {
		t.Error("the archive differs")
	}
	s = nil
	mustDo(t, 200, "GET", base+"/modules/corp_tools/1.10.0/source.json", "", admin).json(t, &s)
	if _, ok := s["strip_prefix"]; ok {
		t.Errorf("an archive with MODULE.bazel at its top has a strip_prefix: %v", s)
	}
	for _, p := range []string{"/modules/corp_tools/2.0.0/MODULE.bazel", "/modules/nope/metadata.json", "/modules/Nope/metadata.json",
		"/modules/corp_tools/1.0.0/patches/x.patch", "/files/corp_tools/1.0.0/other.tar.gz", "/modules/_bazel/metadata.json",
		"/modules/corp_tools/1.0.0/other", "/files/corp_tools/1.0.0/..", "/nothing"} {
		mustDo(t, 404, "GET", base+p, "", admin)
	}

	// The remote: metadata cached, the archive fetched once through the server and checked.
	mustDo(t, 200, "GET", base+"/modules/rules_up/metadata.json", "", admin).json(t, &md)
	if strings.Join(md.Versions, " ") != "0.9.0 1.0.0" || md.Yanked["0.9.0"] != "broken" || md.Homepage != "https://example.org/rules_up" {
		t.Errorf("remote metadata.json = %+v", md)
	}
	s = nil
	mustDo(t, 200, "GET", base+"/modules/rules_up/1.0.0/source.json", "", admin).json(t, &s)
	if s["url"] != base+"/files/rules_up/1.0.0/rules_up-1.0.0.tar.gz" || s["integrity"] != sri(upArchive) || s["mirror_urls"] != nil ||
		s["patch_strip"] != float64(1) {
		t.Errorf("remote source.json = %v", s)
	}
	for range 2 {
		if r := mustDo(t, 200, "GET", s["url"].(string), "", admin); !bytes.Equal(r.body, upArchive) {
			t.Error("the remote archive differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("the upstream archive was fetched %d times", hits.Load())
	}
	if r := mustDo(t, 200, "GET", base+"/modules/rules_up/1.0.0/patches/fix.patch", "", admin); !bytes.Equal(r.body, patch) {
		t.Errorf("patch = %s", r.body)
	}
	mustDo(t, 502, "GET", base+"/modules/rules_up/1.0.0/patches/bad.patch", "", admin)
	mustDo(t, 404, "GET", base+"/modules/rules_up/1.0.0/patches/other.patch", "", admin)
	mustDo(t, 200, "GET", base+"/modules/rules_up/1.0.0/MODULE.bazel", "", admin)
	mustDo(t, 502, "GET", base+"/files/acme_bad/1.0.0/rules_up-1.0.0.tar.gz", "", admin)
	// An archive on a host the remote does not allow stays where the upstream has it, and the server does not fetch it.
	s = nil
	mustDo(t, 200, "GET", base+"/modules/acme_far/1.0.0/source.json", "", admin).json(t, &s)
	if s["url"] != "https://cdn.example.org/acme_far.tar.gz" {
		t.Errorf("a far archive's source.json = %v", s)
	}
	mustDo(t, 404, "GET", base+"/files/acme_far/1.0.0/acme_far.tar.gz", "", admin)
	s = nil
	mustDo(t, 200, "GET", base+"/modules/acme_git/1.0.0/source.json", "", admin).json(t, &s)
	if s["type"] != "git_repository" || s["commit"] != "abc" {
		t.Errorf("a git_repository source.json = %v", s)
	}
	mustDo(t, 502, "GET", u+"/bazel/bazel-remote/modules/broken/metadata.json", "", admin)

	// The upstream's corp_tools is never offered through the virtual repository.
	mustDo(t, 404, "GET", base+"/modules/corp_tools/9.9.9/MODULE.bazel", "", admin)
	mustDo(t, 200, "GET", u+"/bazel/bazel-remote/modules/corp_tools/9.9.9/MODULE.bazel", "", admin)

	// A path-limited reader sees only what it may read, and nothing of a member it may not read.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"bazeldev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, u, "bazeldev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"bazel-dev","repositories":["bazels","bazel-local","bazel-remote"],
		"paths":["rules_up/**"],"grants":[{"user":"bazeldev","actions":["read"]}]}`, admin)
	mustDo(t, 200, "GET", base+"/modules/rules_up/metadata.json", "", dev)
	mustDo(t, 200, "GET", base+"/modules/rules_up/1.0.0/source.json", "", dev)
	mustDo(t, 404, "GET", base+"/modules/corp_tools/metadata.json", "", dev)
	mustDo(t, 404, "GET", base+"/modules/secret_mod/metadata.json", "", dev)
	mustDo(t, 403, "GET", base+"/modules/corp_tools/1.0.0/MODULE.bazel", "", dev)
	mustDo(t, 403, "GET", base+"/files/corp_tools/1.0.0/corp_tools-1.0.0.tar.gz", "", dev)
	mustDo(t, 403, "POST", base+"/api/modules", string(bazelArchive(t, "", `module(name = "rules_up", version = "2.0")`)), dev)

	// Deletes.
	mustDo(t, 405, "DELETE", u+"/bazel/bazel-remote/modules/rules_up/1.0.0", "", admin)
	mustDo(t, 403, "DELETE", base+"/modules/corp_tools/1.0.0", "", dev)
	mustDo(t, 204, "DELETE", base+"/modules/corp_tools/1.0.0", "", admin)
	mustDo(t, 404, "GET", base+"/modules/corp_tools/1.0.0/source.json", "", admin)
	mustDo(t, 204, "DELETE", base+"/modules/corp_tools/1.10.0", "", admin)
	mustDo(t, 404, "DELETE", base+"/modules/corp_tools/1.10.0", "", admin)
	// With no local copy left, the upstream's corp_tools is offered again.
	mustDo(t, 200, "GET", base+"/modules/corp_tools/9.9.9/MODULE.bazel", "", admin)
}
