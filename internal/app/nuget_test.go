// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

// makeNupkg builds a package with a .nuspec at its root; deps is the XML inside <dependencies>.
func makeNupkg(t *testing.T, id, version, deps string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	f, _ := zw.Create(id + ".nuspec")
	_, _ = f.Write([]byte(`<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2013/05/nuspec.xsd"><metadata>
<id>` + id + `</id><version>` + version + `</version><authors>Example Team, Pat</authors>
<description>The ` + id + ` package.</description><tags>example test</tags>
<license type="expression">Apache-2.0</license><dependencies>` + deps + `</dependencies>
</metadata></package>`))
	f, _ = zw.Create("lib/net8.0/" + id + ".dll")
	_, _ = f.Write([]byte("not really a dll"))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// nugetForm is a push request body as dotnet nuget push sends it: the package as the form's only file.
func nugetForm(t *testing.T, pkg []byte) (string, string) {
	t.Helper()
	var buf bytes.Buffer
	mw := multipart.NewWriter(&buf)
	fw, _ := mw.CreateFormFile("package", "package.nupkg")
	_, _ = fw.Write(pkg)
	_ = mw.Close()
	return buf.String(), mw.FormDataContentType()
}

// TestNugetRepository covers the NuGet v3 format on two nodes: pushes with an API key, the service index, flat
// container, registration and search, a remote of a fake feed (fetched once across nodes), a virtual repository
// that keeps upstream versions of locally hosted packages out, deletes and the vulnerability gate.
func TestNugetRepository(t *testing.T) {
	upPkg := makeNupkg(t, "Up.Lib", "1.0.0", "")
	var pkgHits atomic.Int32
	var up *httptest.Server
	up = httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3/index.json":
			_, _ = w.Write([]byte(`{"version":"3.0.0","resources":[{"@id":"` + up.URL + `/flat/","@type":"PackageBaseAddress/3.0.0"}]}`))
		case "/flat/up.lib/index.json":
			_, _ = w.Write([]byte(`{"versions":["1.0.0","2.0.0-beta.1"]}`))
		case "/flat/up.lib/1.0.0/up.lib.1.0.0.nupkg":
			pkgHits.Add(1)
			_, _ = w.Write(upPkg)
		case "/flat/mine.lib/index.json":
			_, _ = w.Write([]byte(`{"versions":["9.0.0"]}`))
		case "/flat/mine.lib/9.0.0/mine.lib.9.0.0.nupkg":
			_, _ = w.Write([]byte("from the internet"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"nu-local","format":"nuget","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"nu-proxy","format":"nuget","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"nugets","format":"nuget","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["nu-local","nu-proxy"],"defaultDeploy":"nu-local"}}`)

	// Pushes, with the API key in X-NuGet-ApiKey, through the virtual repository to its deploy target.
	key := map[string]string{"X-NuGet-ApiKey": strings.TrimPrefix(admin["Authorization"], "Bearer ")}
	body, ct := nugetForm(t, makeNupkg(t, "Mine.Lib", "1.0", `<group targetFramework="net8.0"><dependency id="Up.Lib" version="[1.0.0, )"/></group>`))
	push := a + "/nuget/nugets/api/v2/package"
	mustDo(t, 401, "PUT", push, body, with(nil, "Content-Type", ct))
	mustDo(t, 201, "PUT", push, body, with(key, "Content-Type", ct))
	mustDo(t, 201, "PUT", push, body, with(key, "Content-Type", ct)) // the same package again
	other, ct2 := nugetForm(t, makeNupkg(t, "Mine.Lib", "1.0.0", "<dependency id=\"Other\" version=\"2.0\"/>"))
	mustDo(t, 409, "PUT", push, other, with(key, "Content-Type", ct2))
	mustDo(t, 400, "PUT", push, "not a package", key)
	mustDo(t, 201, "PUT", a+"/nuget/nu-local/api/v2/package/", string(makeNupkg(t, "Mine.Lib", "1.1.0-Beta.2", "")), key) // raw body, trailing slash
	mustDo(t, 405, "PUT", a+"/nuget/nu-proxy/api/v2/package", body, with(key, "Content-Type", ct))

	// The service index points at this server.
	r := mustDo(t, 200, "GET", b+"/nuget/nugets/v3/index.json", "", nil)
	if !strings.Contains(string(r.body), `"`+b+`/nuget/nugets/v3-flatcontainer/","@type":"PackageBaseAddress/3.0.0"`) {
		t.Errorf("service index = %s", r.body)
	}

	// The flat container, on the other node.
	if r := mustDo(t, 200, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/index.json", "", nil); string(r.body) != `{"versions":["1.0.0","1.1.0-beta.2"]}` {
		t.Errorf("versions = %s (the upstream's 9.0.0 of a locally hosted package must not appear)", r.body)
	}
	mustDo(t, 200, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.1.0.0.nupkg", "", nil)
	if r := mustDo(t, 200, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.nuspec", "", nil); !strings.Contains(string(r.body), "<id>Mine.Lib</id>") {
		t.Errorf("nuspec = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/9.0.0/mine.lib.9.0.0.nupkg", "", nil)
	mustDo(t, 200, "GET", b+"/nuget/nu-proxy/v3-flatcontainer/mine.lib/9.0.0/mine.lib.9.0.0.nupkg", "", nil)
	mustDo(t, 404, "GET", b+"/nuget/nugets/v3-flatcontainer/Mine.Lib/index.json", "", nil) // URLs are lower case
	mustDo(t, 404, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0/mine.lib.1.0.nupkg", "", nil)

	// Registration: stored versions carry their manifest.
	r = mustDo(t, 200, "GET", b+"/nuget/nugets/v3/registration/mine.lib/index.json", "", nil)
	var reg struct {
		Items []struct {
			Count int `json:"count"`
			Items []struct {
				CatalogEntry struct {
					ID               string `json:"id"`
					Version          string `json:"version"`
					License          string `json:"licenseExpression"`
					DependencyGroups []struct {
						TargetFramework string `json:"targetFramework"`
						Dependencies    []struct{ ID, Range string }
					} `json:"dependencyGroups"`
				} `json:"catalogEntry"`
				PackageContent string `json:"packageContent"`
			} `json:"items"`
		} `json:"items"`
	}
	if err := json.Unmarshal(r.body, &reg); err != nil || len(reg.Items) != 1 || reg.Items[0].Count != 2 {
		t.Fatalf("registration = %s (%v)", r.body, err)
	}
	e := reg.Items[0].Items[0]
	if e.CatalogEntry.ID != "Mine.Lib" || e.CatalogEntry.Version != "1.0.0" || e.CatalogEntry.License != "Apache-2.0" ||
		len(e.CatalogEntry.DependencyGroups) != 1 || e.CatalogEntry.DependencyGroups[0].Dependencies[0].ID != "Up.Lib" ||
		e.PackageContent != b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.1.0.0.nupkg" {
		t.Errorf("registration entry = %+v", e)
	}

	// The remote: versions from the upstream's flat container, packages fetched once across nodes.
	if r := mustDo(t, 200, "GET", a+"/nuget/nugets/v3-flatcontainer/up.lib/index.json", "", nil); string(r.body) != `{"versions":["1.0.0","2.0.0-beta.1"]}` {
		t.Errorf("remote versions = %s", r.body)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/nuget/nugets/v3-flatcontainer/up.lib/1.0.0/up.lib.1.0.0.nupkg", "", nil); !bytes.Equal(r.body, upPkg) {
			t.Error("remote package differs")
		}
	}
	if pkgHits.Load() != 1 {
		t.Errorf("upstream package fetched %d times", pkgHits.Load())
	}
	mustDo(t, 200, "GET", a+"/nuget/nugets/v3/registration/up.lib/index.json", "", nil)
	mustDo(t, 404, "GET", a+"/nuget/nugets/v3-flatcontainer/nothing/index.json", "", nil)

	// Search covers stored and cached packages.
	r = mustDo(t, 200, "GET", b+"/nuget/nugets/v3/search?q=lib&prerelease=true", "", nil)
	var found struct {
		TotalHits int `json:"totalHits"`
		Data      []struct {
			ID       string `json:"id"`
			Version  string `json:"version"`
			Versions []struct{ Version string }
		} `json:"data"`
	}
	if err := json.Unmarshal(r.body, &found); err != nil || found.TotalHits != 2 || found.Data[0].ID != "Mine.Lib" ||
		found.Data[0].Version != "1.1.0-Beta.2" || found.Data[1].ID != "up.lib" {
		t.Errorf("search = %s", r.body)
	}
	r = mustDo(t, 200, "GET", b+"/nuget/nugets/v3/search?q=mine", "", nil)
	if err := json.Unmarshal(r.body, &found); err != nil || found.TotalHits != 1 || found.Data[0].Version != "1.0.0" {
		t.Errorf("search without prereleases = %s", r.body)
	}

	// The vulnerability gate blocks packages, not manifests.
	feed := osvZip(t, `{"id":"GHSA-nuge-tnug-etnu","aliases":["CVE-2026-5555"],"modified":"2026-11-01T00:00:00Z",`+
		`"summary":"Problem in Mine.Lib","database_specific":{"severity":"HIGH"},"affected":[{"package":`+
		`{"ecosystem":"NuGet","name":"Mine.Lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=NuGet", string(feed), admin)
	if r := do(t, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.1.0.0.nupkg", nil, nil); r.code != 403 || !strings.Contains(string(r.body), "CVE-2026-5555") {
		t.Errorf("vulnerable package = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.nuspec", "", nil)

	// Delete removes the version.
	mustDo(t, 401, "DELETE", a+"/nuget/nugets/api/v2/package/Mine.Lib/1.0.0", "", nil)
	mustDo(t, 204, "DELETE", a+"/nuget/nugets/api/v2/package/Mine.Lib/1.0", "", key)
	if r := mustDo(t, 200, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/index.json", "", nil); string(r.body) != `{"versions":["1.1.0-beta.2"]}` {
		t.Errorf("versions after delete = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/nuget/nugets/v3-flatcontainer/mine.lib/1.0.0/mine.lib.nuspec", "", nil)
	mustDo(t, 404, "DELETE", a+"/nuget/nugets/api/v2/package/Mine.Lib/1.0.0", "", key)
}
