// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for n, c := range files {
		_ = tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(c))})
		_, _ = tw.Write([]byte(c))
	}
	_ = tw.Close()
	_ = zw.Close()
	return b.Bytes()
}

func zipFiles(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	_ = zw.Close()
	return b.Bytes()
}

// TestTerraformRepository covers Terraform repositories on two nodes: service discovery, module uploads and the
// module registry protocol (versions, download with X-Terraform-Get), provider uploads and the provider network
// mirror protocol (index.json, <version>.json with zh: hashes, archives), a remote of a fake registry (module
// archives fetched from where its download answer points, provider archives checked against their SHA-256), a
// virtual repository without remote versions of locally hosted modules and providers, and deletes.
func TestTerraformRepository(t *testing.T) {
	upModule := tarGz(t, map[string]string{"sub/main.tf": "# upstream module"})
	upProvider := zipFiles(t, map[string]string{"terraform-provider-thing_v1.0.0": "binary"})
	var archiveHits, discoveryHits atomic.Int32
	var upDown atomic.Bool
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/.well-known/terraform.json" {
			discoveryHits.Add(1)
		}
		if upDown.Load() {
			w.WriteHeader(http.StatusBadGateway)
			return
		}
		switch r.URL.Path {
		case "/.well-known/terraform.json":
			_, _ = w.Write([]byte(`{"modules.v1":"/v1/modules/","providers.v1":"/v1/providers/"}`))
		case "/v1/modules/example-org/net/aws/versions":
			_, _ = w.Write([]byte(`{"modules":[{"versions":[{"version":"1.0.0"},{"version":"2.0.0"}]}]}`))
		case "/v1/modules/example-org/net/aws/1.0.0/download":
			w.Header().Set("X-Terraform-Get", "/archives/net-1.0.0.tar.gz//sub")
			w.WriteHeader(http.StatusNoContent)
		case "/v1/modules/example-org/net/aws/2.0.0/download":
			w.Header().Set("X-Terraform-Get", "git::https://gitlab.example.org/net?ref=v2")
			w.WriteHeader(http.StatusNoContent)
		case "/v1/modules/acme/app/aws/versions":
			_, _ = w.Write([]byte(`{"modules":[{"versions":[{"version":"9.0.0"}]}]}`))
		case "/archives/net-1.0.0.tar.gz":
			archiveHits.Add(1)
			_, _ = w.Write(upModule)
		case "/v1/providers/example-org/thing/versions":
			_, _ = w.Write([]byte(`{"versions":[{"version":"1.0.0","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]},` +
				`{"version":"1.1.0","protocols":["5.0"],"platforms":[{"os":"linux","arch":"amd64"}]}]}`))
		case "/v1/providers/example-org/thing/1.0.0/download/linux/amd64":
			_, _ = w.Write([]byte(`{"filename":"terraform-provider-thing_1.0.0_linux_amd64.zip","download_url":"` + up.URL +
				`/files/thing-1.0.0.zip","shasum":"` + sha256Hex(upProvider) + `"}`))
		case "/v1/providers/example-org/thing/1.1.0/download/linux/amd64":
			_, _ = w.Write([]byte(`{"filename":"terraform-provider-thing_1.1.0_linux_amd64.zip","download_url":"` + up.URL +
				`/files/thing-1.0.0.zip","shasum":"` + strings.Repeat("0", 64) + `"}`)) // the wrong checksum
		case "/files/thing-1.0.0.zip":
			_, _ = w.Write(upProvider)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	upHost := strings.TrimPrefix(up.URL, "http://")

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"tf-local","format":"terraform","kind":"local"}`)
	createRepo(t, a, `{"name":"tf-remote","format":"terraform","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"tf","format":"terraform","kind":"virtual","virtual":{"members":["tf-local","tf-remote"],"defaultDeploy":"tf-local"}}`)

	if r := mustDo(t, 200, "GET", b+"/.well-known/terraform.json", "", nil); !strings.Contains(string(r.body), `"modules.v1":"/terraform/v1/modules/"`) {
		t.Errorf("discovery = %s", r.body)
	}

	// Module uploads through the virtual repository, and the module registry protocol.
	mod := tarGz(t, map[string]string{"main.tf": "# local module"})
	put := a + "/terraform/tf/modules/acme/app/aws/1.0.0.tar.gz"
	mustDo(t, 401, "PUT", put, string(mod), nil)
	if r := mustDo(t, 201, "PUT", put, string(mod), admin); !strings.Contains(string(r.body), `"modules/acme/app/aws/1.0.0.tar.gz"`) {
		t.Errorf("upload response %s", r.body)
	}
	mustDo(t, 201, "PUT", put, string(mod), admin)
	mustDo(t, 409, "PUT", put, string(tarGz(t, map[string]string{"main.tf": "# changed"})), admin)
	mustDo(t, 400, "PUT", a+"/terraform/tf/modules/acme/app/aws/1.1.0.tar.gz", "not an archive", admin)
	mustDo(t, 404, "PUT", a+"/terraform/tf/modules/acme/app/aws/latest.tar.gz", string(mod), admin)
	mustDo(t, 201, "PUT", a+"/terraform/tf-local/modules/acme/app/aws/1.1.0.zip", string(zipFiles(t, map[string]string{"main.tf": "#"})), admin)
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf-local__acme/app/aws/versions", "", admin); string(r.body) !=
		`{"modules":[{"versions":[{"version":"1.0.0"},{"version":"1.1.0"}]}]}`+"\n" {
		t.Errorf("versions = %s", r.body)
	}
	if r := mustDo(t, 204, "GET", b+"/terraform/v1/modules/tf-local__acme/app/aws/1.1.0/download", "", admin); r.hdr.Get("X-Terraform-Get") !=
		"/terraform/tf-local/modules/acme/app/aws/1.1.0.zip" {
		t.Errorf("X-Terraform-Get = %q", r.hdr.Get("X-Terraform-Get"))
	}
	mustDo(t, 401, "GET", b+"/terraform/v1/modules/tf-local__acme/app/aws/versions", "", nil)
	mustDo(t, 404, "GET", b+"/terraform/v1/modules/acme/app/aws/versions", "", admin) // no repository in the address
	if r := mustDo(t, 200, "GET", b+"/terraform/tf/modules/acme/app/aws/1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, mod) {
		t.Error("module archive differs")
	}

	// Provider uploads and the mirror protocol.
	prov := zipFiles(t, map[string]string{"terraform-provider-widget_v2.0.0": "binary"})
	pbase := "/terraform/tf/providers/registry.example.org/acme/widget/"
	mustDo(t, 201, "PUT", a+pbase+"terraform-provider-widget_2.0.0_linux_amd64.zip", string(prov), admin)
	mustDo(t, 400, "PUT", a+pbase+"terraform-provider-other_2.0.0_linux_amd64.zip", string(prov), admin)
	mustDo(t, 400, "PUT", a+pbase+"terraform-provider-widget_2.0.0_linux_arm64.zip", "not a zip", admin)
	if r := mustDo(t, 200, "GET", b+pbase+"index.json", "", admin); string(r.body) != `{"versions":{"2.0.0":{}}}`+"\n" {
		t.Errorf("index.json = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+pbase+"2.0.0.json", "", admin); !strings.Contains(string(r.body),
		`"linux_amd64":{"hashes":["zh:`+sha256Hex(prov)+`"],"url":"terraform-provider-widget_2.0.0_linux_amd64.zip"}`) {
		t.Errorf("2.0.0.json = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+pbase+"terraform-provider-widget_2.0.0_linux_amd64.zip", "", admin); !bytes.Equal(r.body, prov) {
		t.Error("provider archive differs")
	}

	// The remote: modules from where the download answer points, providers checked against their SHA-256.
	if r := mustDo(t, 204, "GET", a+"/terraform/v1/modules/tf-remote__example-org/net/aws/1.0.0/download", "", admin); r.hdr.Get("X-Terraform-Get") !=
		"/terraform/tf-remote/modules/example-org/net/aws/1.0.0.tar.gz//sub" {
		t.Errorf("remote X-Terraform-Get = %q", r.hdr.Get("X-Terraform-Get"))
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/terraform/tf-remote/modules/example-org/net/aws/1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, upModule) {
			t.Error("remote module archive differs")
		}
	}
	if archiveHits.Load() != 1 {
		t.Errorf("upstream module archive fetched %d times", archiveHits.Load())
	}
	mustDo(t, 502, "GET", a+"/terraform/v1/modules/tf-remote__example-org/net/aws/2.0.0/download", "", admin) // a git host that cannot be cached
	rbase := "/terraform/tf-remote/providers/" + upHost + "/example-org/thing/"
	if r := mustDo(t, 200, "GET", b+rbase+"index.json", "", admin); string(r.body) != `{"versions":{"1.0.0":{},"1.1.0":{}}}`+"\n" {
		t.Errorf("remote index.json = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+rbase+"1.0.0.json", "", admin); !strings.Contains(string(r.body), "zh:"+sha256Hex(upProvider)) {
		t.Errorf("remote 1.0.0.json = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", a+rbase+"terraform-provider-thing_1.0.0_linux_amd64.zip", "", admin); !bytes.Equal(r.body, upProvider) {
		t.Error("remote provider archive differs")
	}
	mustDo(t, 502, "GET", a+rbase+"terraform-provider-thing_1.1.0_linux_amd64.zip", "", admin) // not the listed SHA-256
	mustDo(t, 404, "GET", a+"/terraform/tf-remote/providers/registry.example.org/example-org/thing/index.json", "", admin)

	// Download answers are kept for good: with the upstream down and the metadata expired, a version's archives
	// are listed from cache after trying the service discovery document as often as the versions list alone
	// needs, not again for each platform (which made Terraform time out).
	createRepo(t, a, `{"name":"tf-remote-ttl","format":"terraform","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	tbase := "/terraform/tf-remote-ttl/providers/" + upHost + "/example-org/thing/"
	mustDo(t, 200, "GET", a+tbase+"1.0.0.json", "", admin)
	upDown.Store(true)
	time.Sleep(1100 * time.Millisecond)
	before := discoveryHits.Load()
	mustDo(t, 200, "GET", a+tbase+"index.json", "", admin)
	forVersions := discoveryHits.Load() - before
	time.Sleep(1100 * time.Millisecond)
	before = discoveryHits.Load()
	if r := mustDo(t, 200, "GET", a+tbase+"1.0.0.json", "", admin); !strings.Contains(string(r.body), "zh:"+sha256Hex(upProvider)) {
		t.Errorf("1.0.0.json from cache = %s", r.body)
	}
	if n := discoveryHits.Load() - before; n != forVersions {
		t.Errorf("service discovery tried %d times for 1.0.0.json from cache, want %d (as for index.json)", n, forVersions)
	}
	upDown.Store(false)

	// The virtual repository merges, without remote versions of what a local member hosts.
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf__acme/app/aws/versions", "", admin); strings.Contains(string(r.body), "9.0.0") {
		t.Errorf("virtual versions (the upstream's 9.0.0 must not appear) = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf__example-org/net/aws/versions", "", admin); !strings.Contains(string(r.body), "1.0.0") {
		t.Errorf("virtual remote versions = %s", r.body)
	}
	if r := mustDo(t, 204, "GET", a+"/terraform/v1/modules/tf__example-org/net/aws/1.0.0/download", "", admin); r.hdr.Get("X-Terraform-Get") !=
		"/terraform/tf/modules/example-org/net/aws/1.0.0.tar.gz//sub" {
		t.Errorf("virtual X-Terraform-Get = %q", r.hdr.Get("X-Terraform-Get"))
	}
	if r := mustDo(t, 200, "GET", a+"/terraform/tf/modules/example-org/net/aws/1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, upModule) {
		t.Error("virtual module archive from the remote differs")
	}
	vbase := "/terraform/tf/providers/" + upHost + "/example-org/thing/"
	if r := mustDo(t, 200, "GET", a+vbase+"terraform-provider-thing_1.0.0_linux_amd64.zip", "", admin); !bytes.Equal(r.body, upProvider) {
		t.Error("virtual provider archive from the remote differs")
	}

	// Registry names are case-insensitive: an address in other case finds the hosted module, and the upstream's
	// versions of it stay hidden; an uploaded provider named in other case is served under its lowercase name.
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf__ACME/App/aws/versions", "", admin); strings.Contains(string(r.body), "9.0.0") ||
		!strings.Contains(string(r.body), "1.1.0") {
		t.Errorf("versions in other case = %s", r.body)
	}
	upper := "/terraform/tf/providers/registry.example.org/Acme/Widget/terraform-provider-Widget_3.0.0_linux_amd64.zip"
	mustDo(t, 201, "PUT", a+upper, string(prov), admin)
	if r := mustDo(t, 200, "GET", b+pbase+"index.json", "", admin); !strings.Contains(string(r.body), `"3.0.0"`) {
		t.Errorf("index.json after an upload in other case = %s", r.body)
	}
	mustDo(t, 200, "GET", b+pbase+"terraform-provider-widget_3.0.0_linux_amd64.zip", "", admin)
	mustDo(t, 204, "DELETE", a+upper, "", admin)

	// A virtual repository nested in another hides the upstream's versions of a hosted module too.
	createRepo(t, a, `{"name":"tf-inner","format":"terraform","kind":"virtual","virtual":{"members":["tf-remote"]}}`)
	createRepo(t, a, `{"name":"tf-outer","format":"terraform","kind":"virtual","virtual":{"members":["tf-local","tf-inner"]}}`)
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf-outer__acme/app/aws/versions", "", admin); strings.Contains(string(r.body), "9.0.0") ||
		!strings.Contains(string(r.body), "1.1.0") {
		t.Errorf("nested virtual versions (the upstream's 9.0.0 must not appear) = %s", r.body)
	}
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf-inner__acme/app/aws/versions", "", admin); !strings.Contains(string(r.body), "9.0.0") {
		t.Errorf("inner virtual versions = %s", r.body)
	}
	mustDo(t, 404, "GET", a+"/terraform/v1/modules/tf-outer__acme/app/aws/9.0.0/download", "", admin)
	mustDo(t, 404, "GET", a+"/terraform/tf-outer/modules/acme/app/aws/9.0.0.tar.gz", "", admin)

	// Delete.
	mustDo(t, 401, "DELETE", put, "", nil)
	mustDo(t, 204, "DELETE", a+"/terraform/tf/modules/acme/app/aws/1.0.0.tar.gz", "", admin)
	mustDo(t, 204, "DELETE", a+pbase+"terraform-provider-widget_2.0.0_linux_amd64.zip", "", admin)
	mustDo(t, 404, "GET", b+pbase+"index.json", "", admin)
	if r := mustDo(t, 200, "GET", b+"/terraform/v1/modules/tf-local__acme/app/aws/versions", "", admin); strings.Contains(string(r.body), `"1.0.0"`) {
		t.Errorf("versions after delete = %s", r.body)
	}
}
