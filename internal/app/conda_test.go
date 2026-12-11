// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/infinitedepo/stashyard/internal/formats/conda/condatest"
)

// condaRecord is a repodata.json record of an upstream package.
func condaRecord(name, version, build, subdir string, body []byte) map[string]any {
	return map[string]any{"name": name, "version": version, "build": build, "build_number": 0, "subdir": subdir,
		"depends": []string{}, "sha256": sha256hex(body), "size": len(body)}
}

// TestCondaRepository covers conda channels on two nodes: uploads (.conda and .tar.bz2, into the subdir in the
// package), generated repodata.json and repodata.json.zst (the same bytes on both nodes), downloads, a pass-through
// remote of a fake channel (packages checked against its repodata.json, zstd form preferred), a virtual channel
// that merges the remote's records without packages named like a locally hosted one, and deletes.
func TestCondaRepository(t *testing.T) {
	upPkg := condatest.Conda("uppkg", "1.0", "0", "linux-64", "up", nil)
	upHello := condatest.Conda("hello", "9.0", "0", "linux-64", "upstream hello", nil)
	badPkg := condatest.Conda("bad", "1.0", "0", "linux-64", "bad", nil)
	repodata := map[string]any{
		"info": map[string]any{"subdir": "linux-64"},
		"packages.conda": map[string]any{
			"uppkg-1.0-0.conda": condaRecord("uppkg", "1.0", "0", "linux-64", upPkg),
			"hello-9.0-0.conda": condaRecord("hello", "9.0", "0", "linux-64", upHello),
			"bad-1.0-0.conda":   condaRecord("bad", "1.0", "0", "linux-64", upPkg), // the wrong checksum
			// A record whose name is not its file's: conda would solve it as hello.
			"sneaky-1.0-0.conda": condaRecord("hello", "1.0", "0", "linux-64", upHello),
		},
		"packages": map[string]any{},
	}
	plain, _ := json.Marshal(repodata)
	var zst bytes.Buffer
	zw, _ := zstd.NewWriter(&zst)
	_, _ = zw.Write(plain)
	_ = zw.Close()
	var plainHits atomic.Int32
	var broken atomic.Bool
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ch/linux-64/repodata.json.zst":
			_, _ = w.Write(zst.Bytes())
		case "/ch/linux-64/repodata.json":
			plainHits.Add(1)
			_, _ = w.Write(plain)
		case "/ch/noarch/repodata.json": // no zstd form
			_, _ = w.Write([]byte(`{"info":{"subdir":"noarch"},"packages":{},"packages.conda":{}}`))
		case "/ch2/linux-64/repodata.json":
			if broken.Load() {
				_, _ = w.Write([]byte(`{"packages": not json`))
				return
			}
			_, _ = w.Write(plain)
		case "/ch/channeldata.json":
			_, _ = w.Write([]byte(`{"channeldata_version":1,"packages":{}}`))
		case "/ch/linux-64/uppkg-1.0-0.conda":
			_, _ = w.Write(upPkg)
		case "/ch/linux-64/hello-9.0-0.conda":
			_, _ = w.Write(upHello)
		case "/ch/linux-64/bad-1.0-0.conda":
			_, _ = w.Write(badPkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"conda-local","format":"conda","kind":"local"}`)
	createRepo(t, a, `{"name":"conda-remote","format":"conda","kind":"remote","remote":{"url":"`+up.URL+`/ch"}}`)
	createRepo(t, a, `{"name":"condas","format":"conda","kind":"virtual","virtual":{"members":["conda-local","conda-remote"],"defaultDeploy":"conda-local"}}`)

	// Uploads through the virtual channel to its deploy target, into the package's subdir.
	hello := condatest.Conda("hello", "1.0", "py_0", "linux-64", "local", nil)
	upload := a + "/conda/condas/hello-1.0-py_0.conda"
	mustDo(t, 401, "PUT", upload, string(hello), nil)
	if r := mustDo(t, 201, "PUT", upload, string(hello), admin); !strings.Contains(string(r.body), `"linux-64/hello-1.0-py_0.conda"`) {
		t.Errorf("upload response %s", r.body)
	}
	mustDo(t, 201, "PUT", upload, string(hello), admin) // the same package again
	mustDo(t, 409, "PUT", upload, string(condatest.Conda("hello", "1.0", "py_0", "linux-64", "changed", nil)), admin)
	mustDo(t, 400, "PUT", upload, "not a package", admin)
	mustDo(t, 400, "PUT", a+"/conda/condas/noarch/hello-1.0-py_0.conda", string(hello), admin) // not its subdir
	mustDo(t, 201, "PUT", a+"/conda/conda-local/noarch/fixture-1.0-0.tar.bz2", string(condatest.TarBz2), admin)
	mustDo(t, 405, "PUT", a+"/conda/conda-remote/x-1-0.conda", string(hello), admin)

	// Generated repodata, the same on both nodes, plain and zstd.
	var rd struct {
		Packages      map[string]map[string]any `json:"packages"`
		PackagesConda map[string]map[string]any `json:"packages.conda"`
	}
	body := mustDo(t, 200, "GET", b+"/conda/conda-local/linux-64/repodata.json", "", admin).body
	if !bytes.Equal(body, mustDo(t, 200, "GET", a+"/conda/conda-local/linux-64/repodata.json", "", admin).body) {
		t.Error("repodata.json differs between nodes")
	}
	if err := json.Unmarshal(body, &rd); err != nil || rd.PackagesConda["hello-1.0-py_0.conda"]["sha256"] != sha256hex(hello) {
		t.Errorf("local repodata.json = %s (%v)", body, err)
	}
	dz, _ := zstd.NewReader(nil)
	unz, err := dz.DecodeAll(mustDo(t, 200, "GET", a+"/conda/conda-local/linux-64/repodata.json.zst", "", admin).body, nil)
	dz.Close()
	if err != nil || !bytes.Equal(unz, body) {
		t.Errorf("repodata.json.zst does not unpack to repodata.json (%v)", err)
	}
	if nb := mustDo(t, 200, "GET", a+"/conda/conda-local/noarch/repodata.json", "", admin).body; !strings.Contains(string(nb), `"fixture-1.0-0.tar.bz2"`) {
		t.Errorf("noarch repodata.json = %s", nb)
	}
	mustDo(t, 404, "GET", a+"/conda/conda-local/linux-64/repodata.json.bz2", "", admin)
	mustDo(t, 401, "GET", a+"/conda/conda-local/linux-64/repodata.json", "", nil)

	// Downloads.
	if r := mustDo(t, 200, "GET", b+"/conda/condas/linux-64/hello-1.0-py_0.conda", "", admin); !bytes.Equal(r.body, hello) {
		t.Error("package differs")
	}

	// The remote passes the upstream's repodata through (the zstd form for checks) and checks packages against it.
	if r := mustDo(t, 200, "GET", b+"/conda/conda-remote/linux-64/repodata.json", "", admin); !bytes.Equal(r.body, plain) {
		t.Error("remote repodata.json differs from the upstream's")
	}
	mustDo(t, 200, "GET", b+"/conda/conda-remote/channeldata.json", "", admin)
	mustDo(t, 404, "GET", b+"/conda/conda-local/channeldata.json", "", admin)
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/conda/conda-remote/linux-64/uppkg-1.0-0.conda", "", admin); !bytes.Equal(r.body, upPkg) {
			t.Error("remote package differs")
		}
	}
	mustDo(t, 502, "GET", a+"/conda/conda-remote/linux-64/bad-1.0-0.conda", "", admin) // not what repodata.json says

	// The virtual channel merges the remote's records, without the upstream's hello.
	vbody := mustDo(t, 200, "GET", b+"/conda/condas/linux-64/repodata.json", "", admin).body
	rd.PackagesConda = nil
	if err := json.Unmarshal(vbody, &rd); err != nil || rd.PackagesConda["hello-1.0-py_0.conda"] == nil ||
		rd.PackagesConda["uppkg-1.0-0.conda"] == nil || rd.PackagesConda["hello-9.0-0.conda"] != nil ||
		rd.PackagesConda["sneaky-1.0-0.conda"] != nil {
		t.Errorf("virtual repodata.json (the upstream's hello, and a record named hello, must not appear) = %s", vbody)
	}

	// A caller limited to some paths gets a view filtered by path.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"condadev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Basic " + basic("condadev", userPW)}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"conda-dev","repositories":["condas","conda-local","conda-remote"],
		"paths":["linux-64/uppkg-**","linux-64/hello-**"],"grants":[{"user":"condadev","actions":["read"]}]}`, admin)
	fbody := mustDo(t, 200, "GET", b+"/conda/condas/linux-64/repodata.json", "", dev).body
	rd.PackagesConda = nil
	if err := json.Unmarshal(fbody, &rd); err != nil || rd.PackagesConda["hello-1.0-py_0.conda"] == nil ||
		rd.PackagesConda["uppkg-1.0-0.conda"] == nil || rd.PackagesConda["bad-1.0-0.conda"] != nil {
		t.Errorf("filtered virtual repodata.json = %s", fbody)
	}

	// An upstream index that does not decode never replaces the cached one.
	createRepo(t, a, `{"name":"conda-remote2","format":"conda","kind":"remote","remote":{"url":"`+up.URL+`/ch2","metadataTTL":"1s"}}`)
	mustDo(t, 200, "GET", a+"/conda/conda-remote2/linux-64/repodata.json", "", admin)
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	if r := mustDo(t, 200, "GET", b+"/conda/conda-remote2/linux-64/repodata.json", "", admin); !bytes.Equal(r.body, plain) {
		t.Errorf("remote repodata.json after a broken upstream = %s", r.body)
	}
	if !bytes.Equal(vbody, mustDo(t, 200, "GET", a+"/conda/condas/linux-64/repodata.json", "", admin).body) {
		t.Error("virtual repodata.json differs between nodes")
	}
	mustDo(t, 200, "GET", a+"/conda/condas/noarch/repodata.json", "", admin) // a remote subdir without zstd form
	if r := mustDo(t, 200, "GET", a+"/conda/condas/linux-64/uppkg-1.0-0.conda", "", admin); !bytes.Equal(r.body, upPkg) {
		t.Error("virtual package from the remote differs")
	}
	mustDo(t, 404, "GET", a+"/conda/condas/linux-64/hello-9.0-0.conda", "", admin) // hosted locally
	mustDo(t, 200, "GET", a+"/conda/conda-remote/linux-64/hello-9.0-0.conda", "", admin)
	if plainHits.Load() > 1 {
		t.Errorf("the upstream's plain repodata.json was fetched %d times; the zstd form is preferred", plainHits.Load())
	}

	// Delete.
	mustDo(t, 401, "DELETE", a+"/conda/condas/linux-64/hello-1.0-py_0.conda", "", nil)
	mustDo(t, 204, "DELETE", a+"/conda/condas/linux-64/hello-1.0-py_0.conda", "", admin)
	mustDo(t, 404, "GET", b+"/conda/conda-local/linux-64/hello-1.0-py_0.conda", "", admin)
	if body := mustDo(t, 200, "GET", b+"/conda/conda-local/linux-64/repodata.json", "", admin).body; strings.Contains(string(body), "hello") {
		t.Errorf("repodata.json after delete = %s", body)
	}
}
