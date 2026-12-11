// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// makeCrate builds a .crate: a gzipped tarball of <name>-<version>/ with a Cargo.toml.
func makeCrate(t *testing.T, name, version, extra string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for file, body := range map[string]string{"Cargo.toml": "[package]\nname = \"" + name + "\"\nversion = \"" + version + "\"\n",
		"src/lib.rs": "pub fn hello() {}\n" + extra} {
		_ = tw.WriteHeader(&tar.Header{Name: name + "-" + version + "/" + file, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

// cargoPublish is a publish request body as cargo sends it.
func cargoPublish(meta string, crate []byte) string {
	var b bytes.Buffer
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(meta)))
	b.WriteString(meta)
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(crate)))
	b.Write(crate)
	return b.String()
}

func sha256hex(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// TestCargoRepository covers the Cargo sparse registry on two nodes: publishes with a bare token, index files,
// yank and unyank, a remote of a fake sparse registry serving crates from another host (checked against the index
// checksum, fetched once across nodes), a virtual repository that keeps upstream versions of locally hosted crates
// out, search and the vulnerability gate.
func TestCargoRepository(t *testing.T) {
	upCrate := makeCrate(t, "up-lib", "1.0.0", "")
	var crateHits atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/crates/up-lib/1.0.0/download":
			crateHits.Add(1)
			if r.Header.Get("Authorization") != "" {
				t.Error("credentials sent to the file host")
			}
			_, _ = w.Write(upCrate)
		case "/crates/up-lib/2.0.0/download":
			_, _ = w.Write([]byte("tampered"))
		case "/crates/mine-lib/9.0.0/download":
			_, _ = w.Write(upCrate)
		default:
			http.NotFound(w, r)
		}
	}))
	defer files.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/config.json":
			_, _ = w.Write([]byte(`{"dl":"` + files.URL + `/crates","api":"https://crates.example.org"}`))
		case "/up/-l/up-lib":
			_, _ = w.Write([]byte(`{"name":"up-lib","vers":"1.0.0","deps":[],"cksum":"` + sha256hex(upCrate) + `","features":{},"yanked":false}` + "\n" +
				`{"name":"up-lib","vers":"2.0.0","deps":[],"cksum":"` + sha256hex(upCrate) + `","features":{},"yanked":false}` + "\n"))
		case "/mi/ne/mine-lib", "/mi/ne/mine_lib":
			n := strings.TrimPrefix(r.URL.Path, "/mi/ne/")
			_, _ = w.Write([]byte(`{"name":"` + n + `","vers":"9.0.0","deps":[],"cksum":"` + sha256hex(upCrate) + `","features":{},"yanked":false}` + "\n"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"crates-local","format":"cargo","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"crates-remote","format":"cargo","kind":"remote","anonymousRead":true,
		"remote":{"url":"`+up.URL+`/","password":"secret","username":"u","fileHosts":["`+strings.TrimPrefix(files.URL, "http://")+`"]}}`)
	createRepo(t, a, `{"name":"crates","format":"cargo","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["crates-local","crates-remote"],"defaultDeploy":"crates-local"}}`)

	// Publishes with the token as cargo sends it: the bare key in Authorization.
	key := map[string]string{"Authorization": strings.TrimPrefix(admin["Authorization"], "Bearer ")}
	mine := makeCrate(t, "mine-lib", "1.0.0", "")
	meta := `{"name":"mine-lib","vers":"1.0.0","description":"My library","license":"Apache-2.0","features":{"default":[]},
		"deps":[{"name":"up-lib","version_req":"^1","features":[],"optional":false,"default_features":true,"target":null,"kind":"normal"}]}`
	pub := a + "/cargo/crates/api/v1/crates/new"
	mustDo(t, 401, "PUT", pub, cargoPublish(meta, mine), nil)
	mustDo(t, 200, "PUT", pub, cargoPublish(meta, mine), key)
	mustDo(t, 200, "PUT", pub, cargoPublish(meta, mine), key) // the same crate again
	mustDo(t, 409, "PUT", pub, cargoPublish(meta, makeCrate(t, "mine-lib", "1.0.0", "// changed")), key)
	mustDo(t, 409, "PUT", pub, cargoPublish(strings.Replace(meta, `"vers":"1.0.0"`, `"vers":"1.0.0+build"`, 1),
		makeCrate(t, "mine-lib", "1.0.0+build", "")), key) // build metadata does not make a new version
	mustDo(t, 400, "PUT", pub, cargoPublish(meta, makeCrate(t, "other", "1.0.0", "")), key) // wrong folder in the tarball
	mustDo(t, 400, "PUT", pub, cargoPublish(meta, []byte("not a crate")), key)
	mustDo(t, 409, "PUT", pub, cargoPublish(strings.ReplaceAll(meta, "mine-lib", "mine_lib"), makeCrate(t, "mine_lib", "1.0.0", "")), key)
	mine2 := makeCrate(t, "mine-lib", "1.1.0", "")
	mustDo(t, 200, "PUT", pub, cargoPublish(strings.Replace(meta, `"vers":"1.0.0"`, `"vers":"1.1.0"`, 1), mine2), key)

	// The configuration and index, on the other node.
	r := mustDo(t, 200, "GET", b+"/cargo/crates/index/config.json", "", nil)
	if !strings.Contains(string(r.body), `"dl":"`+b+`/cargo/crates/api/v1/crates"`) || !strings.Contains(string(r.body), `"auth-required":false`) {
		t.Errorf("config = %s", r.body)
	}
	r = mustDo(t, 200, "GET", b+"/cargo/crates/index/mi/ne/mine-lib", "", nil)
	lines := strings.Split(strings.TrimSpace(string(r.body)), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], `"vers":"1.0.0"`) || !strings.Contains(lines[0], `"cksum":"`+sha256hex(mine)+`"`) ||
		!strings.Contains(lines[0], `"req":"^1"`) {
		t.Errorf("index = %s (the upstream's 9.0.0 of a locally hosted crate must not appear)", r.body)
	}
	if r2 := do(t, "GET", b+"/cargo/crates/index/mi/ne/mine-lib", nil, map[string]string{"If-None-Match": r.hdr.Get("ETag")}); r2.code != 304 {
		t.Errorf("revalidation = %d", r2.code)
	}
	mustDo(t, 404, "GET", b+"/cargo/crates/index/xx/ne/mine-lib", "", nil)
	if r := mustDo(t, 200, "GET", b+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/download", "", nil); !bytes.Equal(r.body, mine) {
		t.Error("crate differs")
	}
	mustDo(t, 404, "GET", b+"/cargo/crates/api/v1/crates/mine-lib/9.0.0/download", "", nil)
	// Another spelling of a locally hosted name is the same crate: the upstream's mine_lib is not offered either.
	mustDo(t, 200, "GET", b+"/cargo/crates-remote/index/mi/ne/mine_lib", "", nil)
	mustDo(t, 404, "GET", b+"/cargo/crates/index/mi/ne/mine_lib", "", nil)
	mustDo(t, 404, "GET", b+"/cargo/crates/api/v1/crates/mine_lib/9.0.0/download", "", nil)

	// Yank and unyank.
	mustDo(t, 401, "DELETE", a+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/yank", "", nil)
	mustDo(t, 200, "DELETE", a+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/yank", "", key)
	if r := mustDo(t, 200, "GET", b+"/cargo/crates/index/mi/ne/mine-lib", "", nil); !strings.Contains(strings.Split(string(r.body), "\n")[0], `"yanked":true`) {
		t.Errorf("yanked index = %s", r.body)
	}
	mustDo(t, 200, "GET", b+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/download", "", nil) // still downloadable
	mustDo(t, 200, "PUT", a+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/unyank", "", key)

	// The remote: entries passed through, crates from the file host without credentials, checked and fetched once.
	if r := mustDo(t, 200, "GET", a+"/cargo/crates/index/up/-l/up-lib", "", nil); strings.Count(string(r.body), "\n") != 2 {
		t.Errorf("remote index = %s", r.body)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/cargo/crates/api/v1/crates/up-lib/1.0.0/download", "", nil); !bytes.Equal(r.body, upCrate) {
			t.Error("remote crate differs")
		}
	}
	if crateHits.Load() != 1 {
		t.Errorf("upstream crate fetched %d times", crateHits.Load())
	}
	if r := do(t, "GET", a+"/cargo/crates/api/v1/crates/up-lib/2.0.0/download", nil, nil); r.code != 400 && r.code != 502 {
		t.Errorf("a crate that does not match the index checksum = %d %s", r.code, r.body)
	}

	// Search covers stored and cached crates.
	r = mustDo(t, 200, "GET", b+"/cargo/crates/api/v1/crates?q=lib&per_page=10", "", nil)
	var found struct {
		Crates []struct {
			Name, MaxVersion, Description string
		} `json:"crates"`
		Meta struct{ Total int } `json:"meta"`
	}
	if err := json.Unmarshal(r.body, &found); err != nil || found.Meta.Total != 2 || found.Crates[0].Name != "mine-lib" ||
		found.Crates[0].Description != "My library" || found.Crates[1].Name != "up-lib" {
		t.Errorf("search = %s", r.body)
	}

	// The vulnerability gate.
	feed := osvZip(t, `{"id":"RUSTSEC-2026-0001","aliases":["CVE-2026-6666"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in mine-lib","database_specific":{"severity":"HIGH"},"affected":[{"package":`+
		`{"ecosystem":"crates.io","name":"mine-lib"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.1.0"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=crates.io", string(feed), admin)
	if r := do(t, "GET", b+"/cargo/crates/api/v1/crates/mine-lib/1.0.0/download", nil, nil); r.code != 403 || !strings.Contains(string(r.body), "CVE-2026-6666") {
		t.Errorf("vulnerable crate = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/cargo/crates/api/v1/crates/mine-lib/1.1.0/download", "", nil)
}
