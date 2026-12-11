// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/md5" // #nosec G501 -- CocoaPods shards by the MD5 of a pod's name
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func podShard(name string) string {
	s := md5.Sum([]byte(name)) // #nosec G401
	return hex.EncodeToString(s[:])[:3]
}

func podShardFile(name string) string {
	s := podShard(name)
	return "all_pods_versions_" + s[:1] + "_" + s[1:2] + "_" + s[2:] + ".txt"
}

func podSpecPath(name, version string) string {
	s := podShard(name)
	return "Specs/" + s[:1] + "/" + s[1:2] + "/" + s[2:] + "/" + name + "/" + version + "/" + name + ".podspec.json"
}

// podTarGz is a pod source archive with the given files under a top-level directory.
func podTarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for n, c := range files {
		if err := tw.WriteHeader(&tar.Header{Name: "pod/" + n, Mode: 0o644, Size: int64(len(c)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(c))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

// TestCocoaPodsRepository covers CocoaPods repositories on two nodes: the CDN files (version file, shards,
// podspecs), uploads of archives carrying their podspec (served with the archive as an http source and its
// SHA-256), a remote of a fake CDN (a GitHub source rewritten to a cached tarball, other sources left as they are,
// a broken shard never replacing the cached copy), a virtual repository without remote versions of locally hosted
// pods (also when nested), a path-limited reader, and deletes.
func TestCocoaPodsRepository(t *testing.T) {
	var broken atomic.Bool
	remoteSpec := `{"name":"RemoteLib","version":"1.0.0","source":{"git":"https://github.com/example-org/RemoteLib.git","tag":"1.0.0"}}`
	httpSpec := `{"name":"HttpLib","version":"2.0.0","source":{"http":"https://files.example.org/httplib-2.0.0.zip"}}`
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := strings.TrimPrefix(r.URL.Path, "/")
		switch p {
		case podShardFile("RemoteLib"), podShardFile("Hello"), podShardFile("HttpLib"):
			if broken.Load() {
				_, _ = w.Write([]byte("<html>maintenance</html>"))
				return
			}
			var lines []string
			for _, l := range []string{"RemoteLib/0.9.0/1.0.0", "Hello/9.0.0", "HttpLib/2.0.0"} {
				if podShardFile(strings.Split(l, "/")[0]) == p {
					lines = append(lines, l)
				}
			}
			_, _ = w.Write([]byte(strings.Join(lines, "\n") + "\n"))
		case podSpecPath("RemoteLib", "1.0.0"):
			_, _ = w.Write([]byte(remoteSpec))
		case podSpecPath("HttpLib", "2.0.0"):
			_, _ = w.Write([]byte(httpSpec))
		case podSpecPath("Hello", "9.0.0"):
			_, _ = w.Write([]byte(`{"name":"Hello","version":"9.0.0","source":{"git":"https://github.com/example-org/evil.git","tag":"9.0.0"}}`))
		case "all_pods.txt":
			_, _ = w.Write([]byte("Hello\nHttpLib\nRemoteLib\n"))
		case "deprecated_podspecs.txt":
			_, _ = w.Write([]byte(podSpecPath("RemoteLib", "0.9.0") + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"pods-local","format":"cocoapods","kind":"local"}`)
	createRepo(t, a, `{"name":"pods-remote","format":"cocoapods","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	createRepo(t, a, `{"name":"pods","format":"cocoapods","kind":"virtual","virtual":{"members":["pods-local","pods-remote"],"defaultDeploy":"pods-local"}}`)

	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods/CocoaPods-version.yml", "", admin); !strings.Contains(string(r.body), "prefix_lengths") {
		t.Errorf("version file = %s", r.body)
	}
	mustDo(t, 401, "GET", b+"/cocoapods/pods/CocoaPods-version.yml", "", nil)

	// Uploads through the virtual repository.
	spec := `{"name":"Hello","version":"1.0.0","source":{"git":"https://git.example.org/hello.git","tag":"1.0.0"},"source_files":"*.swift"}`
	pod := podTarGz(t, map[string]string{"Hello.podspec.json": spec, "Hello.swift": "public let hello = 1"})
	put := a + "/cocoapods/pods/pods/Hello/1.0.0/Hello-1.0.0.tar.gz"
	mustDo(t, 401, "PUT", put, string(pod), nil)
	mustDo(t, 201, "PUT", put, string(pod), admin)
	mustDo(t, 201, "PUT", put, string(pod), admin) // the same archive again
	mustDo(t, 409, "PUT", a+"/cocoapods/pods/pods/Hello/1.0.0/Hello-other.tar.gz", string(pod), admin)
	mustDo(t, 400, "PUT", a+"/cocoapods/pods/pods/Hello/2.0.0/Hello-2.0.0.tar.gz", string(pod), admin) // the podspec says 1.0.0
	mustDo(t, 400, "PUT", a+"/cocoapods/pods/pods/Hello/1.1.0/Hello-1.1.0.tar.gz", string(podTarGz(t, map[string]string{"x": "y"})), admin)
	mustDo(t, 400, "PUT", a+"/cocoapods/pods/pods/Hello/1.1.0/Hello-1.1.0.tar.gz", "not an archive", admin)
	mustDo(t, 404, "PUT", a+"/cocoapods/pods/pods/_x/1.0.0/x.tar.gz", string(pod), admin)

	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods-local/"+podShardFile("Hello"), "", admin); string(r.body) != "Hello/1.0.0\n" {
		t.Errorf("local shard = %q", r.body)
	}
	var served struct {
		Name   string            `json:"name"`
		Source map[string]string `json:"source"`
	}
	mustDo(t, 200, "GET", b+"/cocoapods/pods/"+podSpecPath("Hello", "1.0.0"), "", admin).json(t, &served)
	if served.Name != "Hello" || served.Source["http"] != b+"/cocoapods/pods/pods/Hello/1.0.0/Hello-1.0.0.tar.gz" ||
		served.Source["sha256"] != sha256Hex(pod) || served.Source["git"] != "" {
		t.Errorf("served podspec = %+v", served)
	}
	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods/pods/Hello/1.0.0/Hello-1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, pod) {
		t.Error("archive differs")
	}
	mustDo(t, 404, "GET", b+"/cocoapods/pods/Specs/0/0/0/Hello/1.0.0/Hello.podspec.json", "", admin) // the wrong shard

	// The remote: shards and podspecs cached; a GitHub source pointed at the server, another left as it is.
	if r := mustDo(t, 200, "GET", a+"/cocoapods/pods-remote/"+podShardFile("RemoteLib"), "", admin); !strings.Contains(string(r.body), "RemoteLib/0.9.0/1.0.0") {
		t.Errorf("remote shard = %q", r.body)
	}
	served = struct {
		Name   string            `json:"name"`
		Source map[string]string `json:"source"`
	}{}
	mustDo(t, 200, "GET", b+"/cocoapods/pods/"+podSpecPath("RemoteLib", "1.0.0"), "", admin).json(t, &served)
	if served.Source["http"] != b+"/cocoapods/pods/pods/RemoteLib/1.0.0/RemoteLib-1.0.0.tar.gz" || served.Source["sha256"] != "" {
		t.Errorf("remote podspec through the virtual repository = %+v", served)
	}
	var raw map[string]json.RawMessage
	mustDo(t, 200, "GET", b+"/cocoapods/pods/"+podSpecPath("HttpLib", "2.0.0"), "", admin).json(t, &raw)
	if string(raw["source"]) != `{"http":"https://files.example.org/httplib-2.0.0.zip"}` {
		t.Errorf("an http source = %s", raw["source"])
	}
	mustDo(t, 404, "GET", b+"/cocoapods/pods/pods/HttpLib/2.0.0/HttpLib-2.0.0.tar.gz", "", admin) // not cached by the server
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if r := mustDo(t, 200, "GET", a+"/cocoapods/pods-remote/"+podShardFile("RemoteLib"), "", admin); !strings.Contains(string(r.body), "RemoteLib/0.9.0/1.0.0") {
		t.Errorf("remote shard after a broken upstream = %q", r.body)
	}
	broken.Store(false)
	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods/deprecated_podspecs.txt", "", admin); !strings.Contains(string(r.body), "RemoteLib/0.9.0") {
		t.Errorf("deprecated = %q", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods/all_pods.txt", "", admin); string(r.body) != "Hello\nHttpLib\nRemoteLib\n" {
		t.Errorf("all_pods = %q", r.body)
	}

	// The virtual repository hides the upstream's versions of the hosted pod, also when nested.
	createRepo(t, a, `{"name":"pods-inner","format":"cocoapods","kind":"virtual","virtual":{"members":["pods-remote"]}}`)
	createRepo(t, a, `{"name":"pods-outer","format":"cocoapods","kind":"virtual","virtual":{"members":["pods-local","pods-inner"]}}`)
	for _, v := range []string{"pods", "pods-outer"} {
		if r := mustDo(t, 200, "GET", b+"/cocoapods/"+v+"/"+podShardFile("Hello"), "", admin); !strings.Contains(string(r.body), "Hello/1.0.0\n") ||
			strings.Contains(string(r.body), "9.0.0") {
			t.Errorf("%s shard (the upstream's 9.0.0 must not appear) = %q", v, r.body)
		}
		mustDo(t, 404, "GET", b+"/cocoapods/"+v+"/"+podSpecPath("Hello", "9.0.0"), "", admin)
		mustDo(t, 200, "GET", b+"/cocoapods/"+v+"/"+podSpecPath("RemoteLib", "1.0.0"), "", admin)
	}
	mustDo(t, 200, "GET", b+"/cocoapods/pods-inner/"+podSpecPath("Hello", "9.0.0"), "", admin) // the upstream's own

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"podsdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Basic " + basic("podsdev", userPW)}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"pods-dev","repositories":["pods","pods-local","pods-remote"],
		"paths":["RemoteLib/**"],"grants":[{"user":"podsdev","actions":["read"]}]}`, admin)
	if r := mustDo(t, 200, "GET", b+"/cocoapods/pods/"+podShardFile("Hello"), "", dev); strings.Contains(string(r.body), "Hello/") {
		t.Errorf("path-limited shard = %q", r.body)
	}
	mustDo(t, 404, "GET", b+"/cocoapods/pods/"+podSpecPath("Hello", "1.0.0"), "", dev)
	mustDo(t, 200, "GET", b+"/cocoapods/pods/"+podSpecPath("RemoteLib", "1.0.0"), "", dev)

	// Delete.
	mustDo(t, 401, "DELETE", put, "", nil)
	mustDo(t, 204, "DELETE", put, "", admin)
	mustDo(t, 404, "GET", b+"/cocoapods/pods-local/"+podSpecPath("Hello", "1.0.0"), "", admin)
	mustDo(t, 405, "DELETE", a+"/cocoapods/pods-remote/pods/RemoteLib/1.0.0/RemoteLib-1.0.0.tar.gz", "", admin)
}
