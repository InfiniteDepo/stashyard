// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"crypto/sha1" // #nosec G505 -- Composer's dist checksum
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// composerZip is an archive with a composer.json (in a top-level directory, as GitHub serves them) and a file.
func composerZip(t *testing.T, top, composerJSON, content string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range map[string]string{top + "composer.json": composerJSON, top + "src/Hello.php": content} {
		w, _ := zw.Create(n)
		_, _ = w.Write([]byte(c))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func sha1hex(b []byte) string { s := sha1.Sum(b); return hex.EncodeToString(s[:]) } // #nosec G401

type composerMeta struct {
	Packages map[string][]struct {
		Version           string         `json:"version"`
		VersionNormalized string         `json:"version_normalized"`
		Source            map[string]any `json:"source"`
		Dist              struct {
			URL    string `json:"url"`
			Shasum string `json:"shasum"`
		} `json:"dist"`
	} `json:"packages"`
}

// TestComposerRepository covers Composer repositories on two nodes: uploads (version from composer.json or the
// query), generated packages.json and p2 metadata (tagged and dev), downloads, a remote of a fake Composer 2
// repository (minified metadata expanded, VCS-only versions left out, archive URLs rewritten, archives fetched
// from the upstream or an allowed file host and checked against their SHA-1), its GitHub token, a virtual
// repository without remote versions of a locally hosted package, composer audit, and deletes.
func TestComposerRepository(t *testing.T) {
	libZip := composerZip(t, "vendor-lib-abc/", `{"name":"vendor/lib","type":"library"}`, "<?php // lib")
	badZip := composerZip(t, "", `{"name":"vendor/lib"}`, "<?php // changed")
	var archiveHits atomic.Int32
	var broken atomic.Bool
	var up *httptest.Server
	up = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/packages.json":
			_, _ = w.Write([]byte(`{"packages":[],"metadata-url":"/p2/%package%.json"}`))
		case "/p2/vendor/lib.json":
			_, _ = w.Write([]byte(`{"minified":"composer/2.0","packages":{"vendor/lib":[
				{"name":"vendor/lib","version":"2.0.0","type":"library","source":{"type":"git","url":"https://example.org/lib.git","reference":"aaa"},
				 "dist":{"type":"zip","url":"` + up.URL + `/archives/lib-2.0.0.zip","reference":"ref200","shasum":"` + sha1hex(libZip) + `"}},
				{"version":"1.9.0","dist":"__unset"},
				{"version":"1.8.0","dist":{"type":"zip","url":"` + up.URL + `/archives/bad.zip","reference":"ref180","shasum":"` + sha1hex(libZip) + `"}},
				{"version":"1.7.0","dist":{"type":"zip","url":"https://files.example.org/lib-1.7.0.zip","reference":"ref170"}},
				{"version":"latest","dist":{"type":"zip","url":"` + up.URL + `/archives/lib-2.0.0.zip","reference":"refx"}},
				{"version":"1.0.0.0.0.0","dist":{"type":"zip","url":"` + up.URL + `/archives/lib-2.0.0.zip","reference":"refy"}}]}}`))
		case "/flaky/packages.json":
			_, _ = w.Write([]byte(`{"packages":[],"metadata-url":"/flaky/p2/%package%.json"}`))
		case "/flaky/p2/vendor/lib.json":
			if broken.Load() {
				_, _ = w.Write([]byte("<html>maintenance</html>"))
				return
			}
			_, _ = w.Write([]byte(`{"packages":{"vendor/lib":[{"name":"vendor/lib","version":"2.0.0","dist":{"type":"zip","url":"` +
				up.URL + `/archives/lib-2.0.0.zip","reference":"ref200"}}]}}`))
		case "/p2/vendor/lib~dev.json":
			_, _ = w.Write([]byte(`{"minified":"composer/2.0","packages":{"vendor/lib":[
				{"name":"vendor/lib","version":"dev-main","dist":{"type":"zip","url":"` + up.URL + `/archives/lib-2.0.0.zip","reference":"refmain"}}]}}`))
		case "/p2/acme/hello.json":
			_, _ = w.Write([]byte(`{"packages":{"acme/hello":[{"name":"acme/hello","version":"9.0.0","dist":{"type":"zip","url":"` +
				up.URL + `/archives/lib-2.0.0.zip","reference":"evil"}}]}}`))
		case "/archives/lib-2.0.0.zip":
			archiveHits.Add(1)
			_, _ = w.Write(libZip)
		case "/archives/bad.zip":
			_, _ = w.Write(badZip)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"php-local","format":"composer","kind":"local"}`)
	createRepo(t, a, `{"name":"php-remote","format":"composer","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"php","format":"composer","kind":"virtual","virtual":{"members":["php-local","php-remote"],"defaultDeploy":"php-local"}}`)

	// Uploads through the virtual repository to its deploy target.
	hello := composerZip(t, "", `{"name":"acme/hello","version":"1.0.0","autoload":{"psr-4":{"Acme\\":"src/"}}}`, "<?php // 1.0.0")
	mustDo(t, 401, "PUT", a+"/composer/php/hello.zip", string(hello), nil)
	if r := mustDo(t, 201, "PUT", a+"/composer/php/hello.zip", string(hello), admin); !strings.Contains(string(r.body), `"acme/hello/1.0.0.zip"`) {
		t.Errorf("upload response %s", r.body)
	}
	mustDo(t, 201, "PUT", a+"/composer/php/hello.zip", string(hello), admin) // the same archive again
	mustDo(t, 409, "PUT", a+"/composer/php/hello.zip", string(composerZip(t, "", `{"name":"acme/hello","version":"1.0.0"}`, "changed")), admin)
	mustDo(t, 400, "PUT", a+"/composer/php/hello.zip", "not a zip", admin)
	mustDo(t, 400, "PUT", a+"/composer/php/x.zip", string(composerZip(t, "", `{"name":"acme/noversion"}`, "")), admin)
	mustDo(t, 400, "PUT", a+"/composer/php/x.zip?version=2.0.0", string(hello), admin) // not composer.json's version
	for _, v := range []string{"latest", "1.0.0.0.0.0"} {                              // versions Composer cannot read
		mustDo(t, 400, "PUT", a+"/composer/php/x.zip?version="+v, string(composerZip(t, "", `{"name":"acme/other"}`, "")), admin)
	}
	dev := composerZip(t, "", `{"name":"acme/hello"}`, "<?php // dev")
	mustDo(t, 201, "PUT", a+"/composer/php-local/x.zip?version=dev-main", string(dev), admin)
	mustDo(t, 405, "PUT", a+"/composer/php-remote/x.zip", string(hello), admin)

	// packages.json and metadata, the same on both nodes.
	var root struct {
		MetadataURL        string   `json:"metadata-url"`
		AvailablePackages  []string `json:"available-packages"`
		SecurityAdvisories struct {
			APIURL string `json:"api-url"`
		} `json:"security-advisories"`
	}
	mustDo(t, 200, "GET", b+"/composer/php-local/packages.json", "", admin).json(t, &root)
	if root.MetadataURL != b+"/composer/php-local/p2/%package%.json" || len(root.AvailablePackages) != 1 ||
		root.AvailablePackages[0] != "acme/hello" || root.SecurityAdvisories.APIURL != b+"/composer/php-local/api/security-advisories/" {
		t.Errorf("packages.json = %+v", root)
	}
	var meta composerMeta
	mustDo(t, 200, "GET", b+"/composer/php-local/p2/acme/hello.json", "", admin).json(t, &meta)
	if v := meta.Packages["acme/hello"]; len(v) != 1 || v[0].Version != "1.0.0" || v[0].VersionNormalized != "1.0.0.0" || v[0].Dist.Shasum != sha1hex(hello) ||
		v[0].Dist.URL != b+"/composer/php-local/dists/acme/hello/1.0.0.zip" {
		t.Errorf("metadata = %+v", meta)
	}
	meta = composerMeta{}
	mustDo(t, 200, "GET", a+"/composer/php-local/p2/acme/hello~dev.json", "", admin).json(t, &meta)
	if v := meta.Packages["acme/hello"]; len(v) != 1 || v[0].Version != "dev-main" {
		t.Errorf("dev metadata = %+v", meta)
	}
	mustDo(t, 404, "GET", a+"/composer/php-local/p2/acme/none.json", "", admin)
	mustDo(t, 401, "GET", a+"/composer/php-local/p2/acme/hello.json", "", nil)
	if r := mustDo(t, 200, "GET", b+"/composer/php/dists/acme/hello/1.0.0.zip", "", admin); !bytes.Equal(r.body, hello) {
		t.Error("archive differs")
	}

	// The remote expands the upstream's metadata, leaves out VCS-only versions and points archives at itself.
	meta = composerMeta{}
	mustDo(t, 200, "GET", b+"/composer/php-remote/p2/vendor/lib.json", "", admin).json(t, &meta)
	versions := map[string]string{}
	for _, v := range meta.Packages["vendor/lib"] {
		versions[v.Version] = v.Dist.URL
		if v.Source != nil {
			t.Errorf("version %s keeps its source", v.Version)
		}
	}
	if len(versions) != 3 || versions["2.0.0"] != b+"/composer/php-remote/dists/vendor/lib/2.0.0-ref200.zip" || versions["1.9.0"] != "" {
		t.Errorf("remote metadata = %v", versions)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/composer/php-remote/dists/vendor/lib/2.0.0-ref200.zip", "", admin); !bytes.Equal(r.body, libZip) {
			t.Error("remote archive differs")
		}
	}
	if archiveHits.Load() != 1 {
		t.Errorf("upstream archive fetched %d times", archiveHits.Load())
	}
	mustDo(t, 502, "GET", a+"/composer/php-remote/dists/vendor/lib/1.8.0-ref180.zip", "", admin) // not the listed SHA-1
	mustDo(t, 502, "GET", a+"/composer/php-remote/dists/vendor/lib/1.7.0-ref170.zip", "", admin) // a host remote.fileHosts does not list
	mustDo(t, 404, "GET", a+"/composer/php-remote/dists/vendor/lib/nope.zip", "", admin)
	if r := mustDo(t, 200, "GET", a+"/composer/php-remote/dists/vendor/lib/dev-main-refmain.zip", "", admin); !bytes.Equal(r.body, libZip) {
		t.Error("remote dev archive differs")
	}

	// The GitHub token: managed on remotes only, never shown.
	mustDo(t, 401, "PUT", a+"/composer/php-remote/github-token", "example-token-value", nil)
	mustDo(t, 405, "PUT", a+"/composer/php-local/github-token", "example-token-value", admin)
	mustDo(t, 400, "PUT", a+"/composer/php-remote/github-token", "", admin)
	mustDo(t, 204, "PUT", a+"/composer/php-remote/github-token", "example-token-value", admin)
	mustDo(t, 204, "DELETE", a+"/composer/php-remote/github-token", "", admin)

	// The virtual repository merges, without the upstream's acme/hello.
	meta = composerMeta{}
	mustDo(t, 200, "GET", b+"/composer/php/p2/acme/hello.json", "", admin).json(t, &meta)
	if v := meta.Packages["acme/hello"]; len(v) != 1 || v[0].Version != "1.0.0" || v[0].Dist.URL != b+"/composer/php/dists/acme/hello/1.0.0.zip" {
		t.Errorf("virtual metadata (the upstream's 9.0.0 must not appear) = %+v", meta)
	}
	mustDo(t, 404, "GET", a+"/composer/php/dists/acme/hello/9.0.0-evil.zip", "", admin) // hosted locally
	meta = composerMeta{}
	mustDo(t, 200, "GET", a+"/composer/php/p2/vendor/lib.json", "", admin).json(t, &meta)
	if v := meta.Packages["vendor/lib"]; len(v) != 3 || !strings.HasPrefix(v[0].Dist.URL, a+"/composer/php/dists/vendor/lib/") {
		t.Errorf("virtual remote metadata = %+v", meta)
	}
	if r := mustDo(t, 200, "GET", a+"/composer/php/dists/vendor/lib/2.0.0-ref200.zip", "", admin); !bytes.Equal(r.body, libZip) {
		t.Error("virtual archive from the remote differs")
	}
	mustDo(t, 200, "GET", a+"/composer/php/packages.json", "", admin)

	// A virtual repository nested in another hides the upstream's acme/hello too.
	createRepo(t, a, `{"name":"php-inner","format":"composer","kind":"virtual","virtual":{"members":["php-remote"]}}`)
	createRepo(t, a, `{"name":"php-outer","format":"composer","kind":"virtual","virtual":{"members":["php-local","php-inner"]}}`)
	meta = composerMeta{}
	mustDo(t, 200, "GET", b+"/composer/php-outer/p2/acme/hello.json", "", admin).json(t, &meta)
	if v := meta.Packages["acme/hello"]; len(v) != 1 || v[0].Version != "1.0.0" {
		t.Errorf("nested virtual metadata (the upstream's 9.0.0 must not appear) = %+v", meta)
	}
	mustDo(t, 404, "GET", a+"/composer/php-outer/dists/acme/hello/9.0.0-evil.zip", "", admin)

	// An upstream document that does not parse never replaces the cached one.
	createRepo(t, a, `{"name":"php-flaky","format":"composer","kind":"remote","remote":{"url":"`+up.URL+`/flaky","metadataTTL":"1s"}}`)
	mustDo(t, 200, "GET", a+"/composer/php-flaky/p2/vendor/lib.json", "", admin)
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	meta = composerMeta{}
	mustDo(t, 200, "GET", b+"/composer/php-flaky/p2/vendor/lib.json", "", admin).json(t, &meta)
	if v := meta.Packages["vendor/lib"]; len(v) != 1 || v[0].Version != "2.0.0" {
		t.Errorf("metadata after a broken upstream = %+v", meta)
	}

	// composer audit answers from the advisory database.
	feed := osvZip(t, `{"id":"GHSA-0000-1111-2222","aliases":["CVE-2026-0001"],"modified":"2026-11-01T00:00:00Z","published":"2026-10-01T00:00:00Z",`+
		`"summary":"Problem in acme/hello","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"Packagist","name":"acme/hello"},`+
		`"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"1.0.1"}]}]},`+
		// A second affected block naming the same package: one advisory, both ranges.
		`{"package":{"ecosystem":"Packagist","name":"acme/hello"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.0.0"},{"fixed":"2.0.3"}]}]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=Packagist", string(feed), admin)
	var audit struct {
		Advisories map[string][]struct {
			AdvisoryID       string  `json:"advisoryId"`
			AffectedVersions string  `json:"affectedVersions"`
			CVE              *string `json:"cve"`
			ReportedAt       string  `json:"reportedAt"`
			Severity         *string `json:"severity"`
		} `json:"advisories"`
	}
	// b served acme/hello before the import; the change reaches its cache through LISTEN/NOTIFY.
	waitWithin(t, 5*time.Second, func() bool {
		mustDo(t, 200, "POST", b+"/composer/php/api/security-advisories/", "packages%5B0%5D=acme%2Fhello&packages%5B1%5D=vendor%2Flib",
			map[string]string{"Authorization": admin["Authorization"], "Content-Type": "application/x-www-form-urlencoded"}).json(t, &audit)
		return len(audit.Advisories["acme/hello"]) > 0
	})
	adv := audit.Advisories["acme/hello"]
	if len(adv) != 1 || adv[0].AdvisoryID != "GHSA-0000-1111-2222" || adv[0].AffectedVersions != "<1.0.1|>=2.0.0,<2.0.3" || adv[0].CVE == nil ||
		*adv[0].CVE != "CVE-2026-0001" || adv[0].ReportedAt != "2026-10-01 00:00:00" || adv[0].Severity == nil ||
		*adv[0].Severity != "high" || len(audit.Advisories["vendor/lib"]) != 0 {
		t.Errorf("audit = %+v", audit)
	}
	mustDo(t, 401, "GET", b+"/composer/php/api/security-advisories/?packages[]=acme/hello", "", nil)
	if r := mustDo(t, 200, "GET", b+"/composer/php/api/security-advisories/?packages[]=acme/hello", "", admin); !strings.Contains(string(r.body), "GHSA-0000-1111-2222") {
		t.Errorf("GET audit = %s", r.body)
	}

	// Delete.
	mustDo(t, 401, "DELETE", a+"/composer/php/dists/acme/hello/dev-main.zip", "", nil)
	mustDo(t, 204, "DELETE", a+"/composer/php/dists/acme/hello/dev-main.zip", "", admin)
	mustDo(t, 404, "GET", b+"/composer/php-local/p2/acme/hello~dev.json", "", admin)
	var doc map[string]any
	_ = json.Unmarshal(mustDo(t, 200, "GET", b+"/composer/php-local/p2/acme/hello.json", "", admin).body, &doc)
}
