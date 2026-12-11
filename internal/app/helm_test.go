// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"go.yaml.in/yaml/v3"
)

// makeChart builds a chart archive as helm package does.
func makeChart(t *testing.T, name, version, extra string) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for file, body := range map[string]string{
		"Chart.yaml":  "apiVersion: v2\nname: " + name + "\nversion: " + version + "\ndescription: The " + name + " chart\n",
		"values.yaml": "replicas: 1\n" + extra,
	} {
		_ = tw.WriteHeader(&tar.Header{Name: name + "/" + file, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	_ = zw.Close()
	return buf.Bytes()
}

type helmIndex struct {
	Entries map[string][]struct {
		Name    string   `yaml:"name"`
		Version string   `yaml:"version"`
		Digest  string   `yaml:"digest"`
		URLs    []string `yaml:"urls"`
	} `yaml:"entries"`
}

// TestHelmRepository covers classic Helm chart repositories on two nodes: ChartMuseum uploads (raw and with a
// provenance file), the generated index.yaml, downloads, a remote of a fake chart repository (relative URLs, charts
// on another host checked against their digest and fetched without credentials, once across nodes), a virtual
// repository that keeps upstream versions of locally hosted charts out, and deletes.
func TestHelmRepository(t *testing.T) {
	upChart := makeChart(t, "up-chart", "1.0.0", "")
	farChart := makeChart(t, "far-chart", "1.0.0", "")
	var upHits atomic.Int32
	files := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "" {
			t.Error("credentials sent to the file host")
		}
		switch r.URL.Path {
		case "/far-chart-1.0.0.tgz":
			_, _ = w.Write(farChart)
		case "/nodigest-1.0.0.tgz":
			_, _ = w.Write(farChart)
		default:
			http.NotFound(w, r)
		}
	}))
	defer files.Close()
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/index.yaml":
			_, _ = w.Write([]byte(`apiVersion: v1
entries:
  up-chart:
  - {name: up-chart, version: 1.0.0, digest: ` + sha256hex(upChart) + `, urls: [charts/up-chart-1.0.0.tgz], created: "2026-01-01T00:00:00Z"}
  far-chart:
  - {name: far-chart, version: 1.0.0, digest: ` + sha256hex(farChart) + `, urls: ["` + files.URL + `/far-chart-1.0.0.tgz"]}
  nodigest:
  - {name: nodigest, version: 1.0.0, urls: ["` + files.URL + `/nodigest-1.0.0.tgz"]}
  web:
  - {name: web, version: 9.0.0, digest: ` + sha256hex(upChart) + `, urls: [charts/web-9.0.0.tgz]}
`))
		case "/charts/up-chart-1.0.0.tgz":
			upHits.Add(1)
			_, _ = w.Write(upChart)
		case "/charts/web-9.0.0.tgz":
			_, _ = w.Write(upChart)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"helm-local","format":"helm","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"helm-remote","format":"helm","kind":"remote","anonymousRead":true,
		"remote":{"url":"`+up.URL+`","username":"u","password":"secret","fileHosts":["`+strings.TrimPrefix(files.URL, "http://")+`"]}}`)
	createRepo(t, a, `{"name":"charts","format":"helm","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["helm-local","helm-remote"],"defaultDeploy":"helm-local"}}`)

	// Uploads through the virtual repository to its deploy target.
	upload := a + "/helm/charts/api/charts"
	web := makeChart(t, "web", "1.0.0", "")
	mustDo(t, 401, "POST", upload, string(web), nil)
	mustDo(t, 201, "POST", upload, string(web), admin)
	mustDo(t, 201, "POST", upload, string(web), admin) // the same chart again
	mustDo(t, 409, "POST", upload, string(makeChart(t, "web", "1.0.0", "changed: true\n")), admin)
	mustDo(t, 400, "POST", upload, "not a chart", admin)
	web11 := makeChart(t, "web", "1.1.0", "")
	withProv := func(chart []byte, prov string) (string, map[string]string) {
		var form bytes.Buffer
		mw := multipart.NewWriter(&form)
		fw, _ := mw.CreateFormFile("chart", "chart.tgz")
		_, _ = fw.Write(chart)
		fw, _ = mw.CreateFormFile("prov", "chart.tgz.prov")
		_, _ = fw.Write([]byte(prov))
		_ = mw.Close()
		return form.String(), with(admin, "Content-Type", mw.FormDataContentType())
	}
	body, hdr := withProv(web11, "-----BEGIN PGP SIGNED MESSAGE-----\n")
	mustDo(t, 201, "POST", upload, body, hdr)
	mustDo(t, 201, "POST", upload, body, hdr) // a retry with the same signature
	body, hdr = withProv(web11, "-----BEGIN PGP SIGNED MESSAGE-----\nreplaced\n")
	mustDo(t, 409, "POST", upload, body, hdr) // a published version's signature is immutable
	mustDo(t, 405, "POST", a+"/helm/helm-remote/api/charts", string(web), admin)

	// The index, on the other node: local versions only for web, upstream charts with URLs here.
	r := mustDo(t, 200, "GET", b+"/helm/charts/index.yaml", "", nil)
	var idx helmIndex
	if err := yaml.Unmarshal(r.body, &idx); err != nil {
		t.Fatal(err)
	}
	if w := idx.Entries["web"]; len(w) != 2 || w[0].Version != "1.1.0" || w[1].Version != "1.0.0" ||
		w[1].URLs[0] != "charts/web/web-1.0.0.tgz" || w[1].Digest != sha256hex(web) {
		t.Errorf("web entries = %+v (the upstream's 9.0.0 of a locally hosted chart must not appear)", w)
	}
	if u := idx.Entries["up-chart"]; len(u) != 1 || u[0].URLs[0] != "charts/up-chart/up-chart-1.0.0.tgz" {
		t.Errorf("up-chart entries = %+v", u)
	}
	if f := idx.Entries["far-chart"]; len(f) != 1 || f[0].URLs[0] != "charts/far-chart/far-chart-1.0.0.tgz" {
		t.Errorf("far-chart entries = %+v", f)
	}
	if r2 := do(t, "GET", b+"/helm/charts/index.yaml", nil, map[string]string{"If-None-Match": r.hdr.Get("ETag")}); r2.code != 304 {
		t.Errorf("revalidation = %d", r2.code)
	}

	// Downloads.
	if r := mustDo(t, 200, "GET", b+"/helm/charts/charts/web-1.0.0.tgz", "", nil); !bytes.Equal(r.body, web) {
		t.Error("chart differs")
	}
	if r := mustDo(t, 200, "GET", b+"/helm/charts/charts/web/web-1.1.0.tgz.prov", "", nil); string(r.body) != "-----BEGIN PGP SIGNED MESSAGE-----\n" {
		t.Errorf("prov = %s", r.body)
	}
	mustDo(t, 200, "GET", b+"/helm/charts/charts/web/web-1.0.0.tgz", "", nil)
	mustDo(t, 404, "GET", b+"/helm/charts/charts/web/other-1.0.0.tgz", "", nil)

	// A flat file name that names two charts is served by neither: only the URLs with the chart's folder.
	amb1, amb2 := makeChart(t, "amb", "1.0.0-b-2.0.0", ""), makeChart(t, "amb-1.0.0-b", "2.0.0", "")
	mustDo(t, 201, "POST", upload, string(amb1), admin)
	mustDo(t, 200, "GET", b+"/helm/charts/charts/amb-1.0.0-b-2.0.0.tgz", "", nil) // only one stored: served
	mustDo(t, 201, "POST", upload, string(amb2), admin)
	mustDo(t, 404, "GET", b+"/helm/charts/charts/amb-1.0.0-b-2.0.0.tgz", "", nil)
	if r := mustDo(t, 200, "GET", b+"/helm/charts/charts/amb/amb-1.0.0-b-2.0.0.tgz", "", nil); !bytes.Equal(r.body, amb1) {
		t.Error("amb 1.0.0-b-2.0.0 differs")
	}
	if r := mustDo(t, 200, "GET", b+"/helm/charts/charts/amb-1.0.0-b/amb-1.0.0-b-2.0.0.tgz", "", nil); !bytes.Equal(r.body, amb2) {
		t.Error("amb-1.0.0-b 2.0.0 differs")
	}

	// With overwrites allowed, a new chart without a signature drops the old chart's signature.
	createRepo(t, a, `{"name":"helm-mutable","format":"helm","kind":"local","anonymousRead":true,"local":{"allowOverwrite":true}}`)
	body, hdr = withProv(web11, "sig\n")
	mustDo(t, 201, "POST", a+"/helm/helm-mutable/api/charts", body, hdr)
	mustDo(t, 200, "GET", b+"/helm/helm-mutable/charts/web/web-1.1.0.tgz.prov", "", nil)
	mustDo(t, 201, "POST", a+"/helm/helm-mutable/api/charts", string(makeChart(t, "web", "1.1.0", "new: true\n")), admin)
	mustDo(t, 404, "GET", b+"/helm/helm-mutable/charts/web/web-1.1.0.tgz.prov", "", nil)
	mustDo(t, 404, "GET", b+"/helm/charts/charts/web-9.0.0.tgz", "", nil)
	mustDo(t, 200, "GET", b+"/helm/helm-remote/charts/web-9.0.0.tgz", "", nil)
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/helm/charts/charts/up-chart-1.0.0.tgz", "", nil); !bytes.Equal(r.body, upChart) {
			t.Error("remote chart differs")
		}
	}
	if upHits.Load() != 1 {
		t.Errorf("upstream chart fetched %d times", upHits.Load())
	}
	if r := mustDo(t, 200, "GET", a+"/helm/charts/charts/far-chart-1.0.0.tgz", "", nil); !bytes.Equal(r.body, farChart) {
		t.Error("chart from the file host differs")
	}
	mustDo(t, 502, "GET", a+"/helm/charts/charts/nodigest-1.0.0.tgz", "", nil) // another host needs a digest
	mustDo(t, 404, "GET", a+"/helm/charts/charts/nothing-1.0.0.tgz", "", nil)
	mustDo(t, 404, "GET", a+"/helm/charts/charts/web.tgz", "", nil)

	// Delete removes the version and its provenance file.
	mustDo(t, 401, "DELETE", a+"/helm/charts/api/charts/web/1.1.0", "", nil)
	mustDo(t, 200, "DELETE", a+"/helm/charts/api/charts/web/1.1.0", "", admin)
	mustDo(t, 404, "GET", b+"/helm/charts/charts/web-1.1.0.tgz.prov", "", nil)
	r = mustDo(t, 200, "GET", b+"/helm/charts/index.yaml", "", nil)
	idx = helmIndex{}
	if err := yaml.Unmarshal(r.body, &idx); err != nil || len(idx.Entries["web"]) != 1 {
		t.Errorf("index after delete = %s", r.body)
	}
	mustDo(t, 404, "DELETE", a+"/helm/charts/api/charts/web/1.1.0", "", admin)
}
