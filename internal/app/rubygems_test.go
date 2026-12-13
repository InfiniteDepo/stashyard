// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"crypto/md5" // #nosec G501 -- the compact index's checksum
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// makeGem builds a .gem file: a tar holding metadata.gz (the YAML specification) and data.tar.gz.
func makeGem(t *testing.T, name, version, platform, deps string) []byte {
	t.Helper()
	spec := fmt.Sprintf(`--- !ruby/object:Gem::Specification
name: %s
version: !ruby/object:Gem::Version
  version: %s
platform: %s
authors:
- Example Author
email: owner@example.com
summary: Test gem %s
licenses:
- MIT
date: 2026-01-02 00:00:00.000000000 Z
dependencies:%s
required_ruby_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: 2.7.0
required_rubygems_version: !ruby/object:Gem::Requirement
  requirements:
  - - ">="
    - !ruby/object:Gem::Version
      version: '0'
specification_version: 4
rubygems_version: 3.5.9
`, name, version, platform, name, deps)
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(b)
		_ = zw.Close()
		return buf.Bytes()
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, f := range []struct {
		name string
		body []byte
	}{{"metadata.gz", gz([]byte(spec))}, {"data.tar.gz", gz([]byte("lib/" + name + ".rb"))}} {
		_ = tw.WriteHeader(&tar.Header{Name: f.name, Mode: 0o444, Size: int64(len(f.body))})
		_, _ = tw.Write(f.body)
	}
	_ = tw.Close()
	return buf.Bytes()
}

const rakeDep = `
- !ruby/object:Gem::Dependency
  name: rake
  requirement: &1 !ruby/object:Gem::Requirement
    requirements:
    - - "~>"
      - !ruby/object:Gem::Version
        version: '13.0'
  type: :runtime
  prerelease: false
  version_requirements: *1
- !ruby/object:Gem::Dependency
  name: rspec
  requirement: !ruby/object:Gem::Requirement
    requirements:
    - - ">="
      - !ruby/object:Gem::Version
        version: '0'
  type: :development
  prerelease: false`

func md5hex(b []byte) string {
	s := md5.Sum(b) // #nosec G401 -- see the import
	return hex.EncodeToString(s[:])
}

// TestRubygemsRepository covers the RubyGems format through its HTTP protocol on two nodes: gem push (with a bare
// API key, as gem sends it) and yank, the compact index, the legacy index and quick specifications, a remote of
// a fake gem server (sha256 and specification checks, one fetch across nodes), a virtual repository that keeps
// upstream versions of locally hosted gems out, and the vulnerability gate.
func TestRubygemsRepository(t *testing.T) {
	rack := makeGem(t, "rack", "3.0.0", "ruby", " []")
	impostor := makeGem(t, "other", "1.0.0", "ruby", " []")
	upInfo := map[string]string{
		"rack":  "---\n3.0.0 |checksum:" + sum(rack) + ",ruby:>= 2.4\n3.0.1 |checksum:" + sum([]byte("real")) + "\n",
		"hello": "---\n9.0.0 |checksum:" + sum([]byte("x")) + "\n",
		"fake":  "---\n1.0.0 |checksum:" + sum(impostor) + "\n",
	}
	var gemHits atomic.Int32
	up := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/versions":
			_, _ = io.WriteString(w, "created_at: 2026-01-01T00:00:00Z\n---\n")
			for _, g := range []string{"fake", "hello", "rack"} {
				vs := map[string]string{"fake": "1.0.0", "hello": "9.0.0", "rack": "3.0.0,3.0.1"}[g]
				fmt.Fprintf(w, "%s %s %s\n", g, vs, md5hex([]byte(upInfo[g])))
			}
		case strings.HasPrefix(r.URL.Path, "/info/") && upInfo[r.URL.Path[6:]] != "":
			_, _ = io.WriteString(w, upInfo[r.URL.Path[6:]])
		case r.URL.Path == "/gems/rack-3.0.0.gem":
			gemHits.Add(1)
			_, _ = w.Write(rack)
		case r.URL.Path == "/gems/rack-3.0.1.gem":
			_, _ = w.Write([]byte("tampered"))
		case r.URL.Path == "/gems/fake-1.0.0.gem":
			_, _ = w.Write(impostor)
		case r.URL.Path == "/quick/Marshal.4.8/rack-3.0.0.gemspec.rz":
			_, _ = w.Write([]byte("upstream quick spec"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"gem-local","format":"rubygems","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"rubygems-org","format":"rubygems","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"gems","format":"rubygems","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["gem-local","rubygems-org"],"defaultDeploy":"gem-local"}}`)
	key := map[string]string{"Authorization": token} // gem push sends the key bare

	// Push through the virtual repository.
	hello := makeGem(t, "hello", "1.0.0", "ruby", rakeDep)
	mustDo(t, 401, "POST", a+"/rubygems/gems/api/v1/gems", string(hello), nil)
	if r := mustDo(t, 200, "POST", a+"/rubygems/gems/api/v1/gems", string(hello), key); !strings.Contains(string(r.body), "Successfully registered gem: hello (1.0.0)") {
		t.Errorf("push = %s", r.body)
	}
	mustDo(t, 200, "POST", b+"/rubygems/gem-local/api/v1/gems", string(hello), admin) // the same gem again
	if r := do(t, "POST", b+"/rubygems/gem-local/api/v1/gems", bytes.NewReader(makeGem(t, "hello", "1.0.0", "ruby", " []")), key); r.code != 409 {
		t.Errorf("changed re-push = %d %s", r.code, r.body)
	}
	mustDo(t, 400, "POST", a+"/rubygems/gem-local/api/v1/gems", "not a gem", key)
	hello11 := makeGem(t, "hello", "1.1.0", "ruby", " []")
	mustDo(t, 200, "POST", a+"/rubygems/gem-local/api/v1/gems", string(hello11), key)
	helloJava := makeGem(t, "hello", "1.1.0", "java", " []")
	mustDo(t, 200, "POST", a+"/rubygems/gem-local/api/v1/gems", string(helloJava), key)

	// The compact index, on the other node.
	info := mustDo(t, 200, "GET", b+"/rubygems/gems/info/hello", "", nil).body
	want := "---\n1.0.0 rake:~> 13.0|checksum:" + sum(hello) + ",ruby:>= 2.7.0\n1.1.0 |checksum:" + sum(hello11) +
		",ruby:>= 2.7.0\n1.1.0-java |checksum:" + sum(helloJava) + ",ruby:>= 2.7.0\n"
	if string(info) != want {
		t.Errorf("info = %q, want %q", info, want)
	}
	r := mustDo(t, 200, "GET", b+"/rubygems/gems/versions", "", nil)
	versions := string(r.body)
	if !strings.Contains(versions, "\n---\nhello 1.0.0,1.1.0,1.1.0-java "+md5hex(info)+"\n") ||
		!strings.Contains(versions, "\nrack 3.0.0,3.0.1 "+md5hex([]byte(upInfo["rack"]))+"\n") ||
		strings.Contains(versions, "hello 9.0.0") {
		t.Errorf("versions = %s", versions)
	}
	if r.hdr.Get("ETag") != `"`+md5hex(r.body)+`"` { // Bundler 2.4 and older check the file against it
		t.Errorf("versions ETag %s is not the body's MD5", r.hdr.Get("ETag"))
	}
	mustDo(t, 304, "GET", b+"/rubygems/gems/versions", "", map[string]string{"If-None-Match": r.hdr.Get("ETag")})
	mustDo(t, 304, "GET", a+"/rubygems/gems/versions", "", map[string]string{"If-None-Match": r.hdr.Get("ETag")})
	if r := mustDo(t, 200, "GET", a+"/rubygems/gems/info/rack", "", map[string]string{"Range": "bytes=5-"}); string(r.body) != upInfo["rack"] {
		t.Errorf("remote info through the virtual = %q", r.body)
	}
	if r := mustDo(t, 200, "GET", a+"/rubygems/gems/names", "", nil); string(r.body) != "---\nfake\nhello\nrack\n" {
		t.Errorf("names = %q", r.body)
	}
	if r := mustDo(t, 200, "GET", a+"/rubygems/gem-local/versions", "", nil); strings.Contains(string(r.body), "rack") {
		t.Errorf("local versions = %s", r.body)
	}

	// Downloads, quick specifications and the legacy index.
	if r := mustDo(t, 200, "GET", b+"/rubygems/gems/gems/hello-1.0.0.gem", "", nil); !bytes.Equal(r.body, hello) {
		t.Error("gem content differs")
	}
	mustDo(t, 200, "GET", b+"/rubygems/gems/gems/hello-1.1.0-java.gem", "", nil)
	mustDo(t, 404, "GET", b+"/rubygems/gems/gems/hello-9.0.0.gem", "", nil) // the upstream's, of a locally hosted gem
	zr, err := zlib.NewReader(bytes.NewReader(mustDo(t, 200, "GET", b+"/rubygems/gems/quick/Marshal.4.8/hello-1.0.0.gemspec.rz", "", nil).body))
	if err != nil {
		t.Fatal(err)
	}
	if spec, _ := io.ReadAll(zr); !bytes.HasPrefix(spec, []byte("\x04\x08u:\x17Gem::Specification")) || !bytes.Contains(spec, []byte("rake")) {
		t.Errorf("quick spec = %q", spec)
	}
	gz, err := gzip.NewReader(bytes.NewReader(mustDo(t, 200, "GET", a+"/rubygems/gems/specs.4.8.gz", "", nil).body))
	if err != nil {
		t.Fatal(err)
	}
	if specs, _ := io.ReadAll(gz); !bytes.Contains(specs, []byte("hello")) || !bytes.Contains(specs, []byte("rack")) {
		t.Errorf("specs = %q", specs)
	}

	// The remote: fetched once across nodes, checked against the compact index and the gem's own specification.
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/rubygems/gems/gems/rack-3.0.0.gem", "", nil); !bytes.Equal(r.body, rack) {
			t.Error("remote gem differs")
		}
	}
	if gemHits.Load() != 1 {
		t.Errorf("upstream gem fetched %d times", gemHits.Load())
	}
	mustDo(t, 502, "GET", a+"/rubygems/rubygems-org/gems/rack-3.0.1.gem", "", nil)
	mustDo(t, 502, "GET", a+"/rubygems/rubygems-org/gems/fake-1.0.0.gem", "", nil)
	mustDo(t, 404, "GET", a+"/rubygems/rubygems-org/gems/rack-9.0.0.gem", "", nil)
	if r := mustDo(t, 200, "GET", a+"/rubygems/gems/quick/Marshal.4.8/rack-3.0.0.gemspec.rz", "", nil); string(r.body) != "upstream quick spec" {
		t.Errorf("remote quick spec = %q", r.body)
	}

	// The vulnerability gate.
	feed := osvZip(t, `{"id":"GHSA-0000-0000-0001","aliases":["CVE-2026-3333"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in hello","database_specific":{"severity":"HIGH"},"affected":[{"package":`+
		`{"ecosystem":"RubyGems","name":"hello"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=RubyGems", string(feed), admin)
	if r := do(t, "GET", b+"/rubygems/gems/gems/hello-1.0.0.gem", nil, nil); r.code != 403 || !strings.Contains(string(r.body), "CVE-2026-3333") {
		t.Errorf("vulnerable gem = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/rubygems/gems/gems/hello-1.1.0.gem", "", nil)

	// Yank removes the version.
	yank := with(key, "Content-Type", "application/x-www-form-urlencoded")
	mustDo(t, 401, "DELETE", a+"/rubygems/gems/api/v1/gems/yank", "gem_name=hello&version=1.0.0", nil)
	mustDo(t, 200, "DELETE", a+"/rubygems/gems/api/v1/gems/yank", "gem_name=hello&version=1.0.0", yank)
	mustDo(t, 404, "DELETE", a+"/rubygems/gems/api/v1/gems/yank", "gem_name=hello&version=1.0.0", yank)
	if r := mustDo(t, 200, "GET", b+"/rubygems/gems/info/hello", "", nil); strings.Contains(string(r.body), "1.0.0 ") {
		t.Errorf("info after yank = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/rubygems/gems/gems/hello-1.0.0.gem", "", nil)
}
