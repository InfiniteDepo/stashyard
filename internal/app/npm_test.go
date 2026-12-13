// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/sha1" // #nosec G505 -- npm's shasum, as clients send it
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// npmDist computes the dist fields npm sends for a tarball.
func npmDist(tgz []byte) map[string]string {
	s1 := sha1.Sum(tgz) // #nosec G401 -- npm's shasum
	s512 := sha512.Sum512(tgz)
	return map[string]string{"shasum": hex.EncodeToString(s1[:]), "integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:])}
}

// npmPublish builds the body of npm publish for one version.
func npmPublish(name, version string, tgz []byte, tags map[string]string) string {
	base := name[strings.LastIndex(name, "/")+1:]
	doc := map[string]any{
		"name": name, "dist-tags": tags,
		"versions": map[string]any{version: map[string]any{
			"name": name, "version": version, "license": "MIT", "description": "test package " + name,
			"dist": npmDist(tgz),
		}},
		"_attachments": map[string]any{name + "-" + version + ".tgz": map[string]any{
			"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz),
		}},
	}
	_ = base
	b, _ := json.Marshal(doc)
	return string(b)
}

// reset clears a document before decoding into it again, since decoding merges into existing maps.
func reset(d *npmDoc) *npmDoc {
	*d = npmDoc{}
	return d
}

type npmDoc struct {
	Name     string            `json:"name"`
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]struct {
		Version    string `json:"version"`
		Deprecated string `json:"deprecated"`
		Dist       struct {
			Tarball   string `json:"tarball"`
			Integrity string `json:"integrity"`
		} `json:"dist"`
	} `json:"versions"`
	Time map[string]string `json:"time"`
	Rev  string            `json:"_rev"`
}

// TestNpmRegistry covers the npm format through its HTTP protocol on two nodes: publish (scoped too), dist-tags,
// deprecate, unpublish, a remote of a fake upstream with integrity checks and caching, a virtual repository, the
// audit endpoint and the vulnerability gate.
func TestNpmRegistry(t *testing.T) {
	var hits atomic.Int32
	leftPad := []byte("left-pad tarball bytes")
	tampered := []byte("not what the integrity says")
	var upstream *httptest.Server
	upstream = httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/left-pad":
			d1, d2 := npmDist(leftPad), npmDist([]byte("the real 1.1.0"))
			d1["tarball"] = upstream.URL + "/left-pad/-/left-pad-1.0.0.tgz"
			d2["tarball"] = "https://registry.example.org/left-pad/-/left-pad-1.1.0.tgz" // another host: fetched from the upstream
			_ = json.NewEncoder(w).Encode(map[string]any{
				"name": "left-pad", "dist-tags": map[string]string{"latest": "1.1.0"},
				"versions": map[string]any{
					"1.0.0": map[string]any{"name": "left-pad", "version": "1.0.0", "license": "WTFPL", "dist": d1},
					"1.1.0": map[string]any{"name": "left-pad", "version": "1.1.0", "dist": d2},
				},
				"time": map[string]string{"1.0.0": "2016-03-01T00:00:00.000Z", "1.1.0": "2016-04-01T00:00:00.000Z"},
			})
		case "/left-pad/-/left-pad-1.0.0.tgz":
			hits.Add(1)
			_, _ = w.Write(leftPad)
		case "/left-pad/-/left-pad-1.1.0.tgz":
			_, _ = w.Write(tampered)
		default:
			http.NotFound(w, r)
		}
	})))
	defer upstream.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"js-local","format":"npm","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"js-remote","format":"npm","kind":"remote","anonymousRead":true,"remote":{"url":"`+upstream.URL+`"}}`)
	createRepo(t, a, `{"name":"js","format":"npm","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["js-local","js-remote"],"defaultDeploy":"js-local"}}`)

	// Publish through the virtual repository; anonymous publishes are refused.
	tgz := []byte("my-lib 1.0.0 tarball")
	mustDo(t, 401, "PUT", a+"/npm/js/my-lib", npmPublish("my-lib", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), nil)
	mustDo(t, 201, "PUT", a+"/npm/js/my-lib", npmPublish("my-lib", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), admin)
	mustDo(t, 201, "PUT", b+"/npm/js-local/my-lib", npmPublish("my-lib", "1.0.0", tgz, nil), admin) // the same tarball: a retry
	mustDo(t, 409, "PUT", b+"/npm/js-local/my-lib", npmPublish("my-lib", "1.0.0", []byte("other tarball"), nil), admin)
	bad := strings.Replace(npmPublish("my-lib", "1.0.1", tgz, nil), base64.StdEncoding.EncodeToString(tgz),
		base64.StdEncoding.EncodeToString([]byte("other bytes")), 1)
	mustDo(t, 400, "PUT", a+"/npm/js-local/my-lib", bad, admin)
	beta := []byte("my-lib 2.0.0-beta.1")
	mustDo(t, 201, "PUT", a+"/npm/js-local/my-lib", npmPublish("my-lib", "2.0.0-beta.1", beta, map[string]string{"next": "2.0.0-beta.1"}), admin)

	// The packument on the other node lists both, with tarballs on the repository asked.
	var doc npmDoc
	mustDo(t, 200, "GET", b+"/npm/js-local/my-lib", "", nil).json(t, reset(&doc))
	if doc.Name != "my-lib" || len(doc.Versions) != 2 || doc.DistTags["latest"] != "1.0.0" || doc.DistTags["next"] != "2.0.0-beta.1" ||
		doc.Time["1.0.0"] == "" || doc.Rev == "" {
		t.Fatalf("packument = %+v", doc)
	}
	tarball := doc.Versions["1.0.0"].Dist.Tarball
	if tarball != b+"/npm/js-local/my-lib/-/my-lib-1.0.0.tgz" {
		t.Errorf("tarball URL = %s", tarball)
	}
	if r := mustDo(t, 200, "GET", tarball, "", nil); !bytes.Equal(r.body, tgz) {
		t.Error("tarball content differs")
	}
	var v struct{ Version string }
	mustDo(t, 200, "GET", a+"/npm/js-local/my-lib/next", "", nil).json(t, &v)
	if v.Version != "2.0.0-beta.1" {
		t.Errorf("version by tag = %+v", v)
	}

	// Dist-tags.
	mustDo(t, 200, "PUT", a+"/npm/js-local/-/package/my-lib/dist-tags/stable", `"1.0.0"`, admin)
	mustDo(t, 404, "PUT", a+"/npm/js-local/-/package/my-lib/dist-tags/stable", `"9.9.9"`, admin)
	mustDo(t, 400, "DELETE", a+"/npm/js-local/-/package/my-lib/dist-tags/latest", "", admin)
	var tags map[string]string
	mustDo(t, 200, "GET", b+"/npm/js/-/package/my-lib/dist-tags", "", nil).json(t, &tags)
	if tags["stable"] != "1.0.0" || tags["latest"] != "1.0.0" {
		t.Errorf("dist-tags = %v", tags)
	}
	mustDo(t, 200, "DELETE", a+"/npm/js-local/-/package/my-lib/dist-tags/stable", "", admin)

	// Deprecate (a packument PUT without tarballs), then unpublish one version as npm does.
	mustDo(t, 200, "GET", a+"/npm/js-local/my-lib", "", admin).json(t, reset(&doc))
	var full map[string]any
	mustDo(t, 200, "GET", a+"/npm/js-local/my-lib", "", admin).json(t, &full)
	full["versions"].(map[string]any)["2.0.0-beta.1"].(map[string]any)["deprecated"] = "use 1.0.0"
	body, _ := json.Marshal(full)
	mustDo(t, 201, "PUT", a+"/npm/js-local/my-lib/-rev/"+doc.Rev, string(body), admin)
	mustDo(t, 200, "GET", b+"/npm/js-local/my-lib", "", nil).json(t, reset(&doc))
	if doc.Versions["2.0.0-beta.1"].Deprecated != "use 1.0.0" {
		t.Errorf("deprecation = %+v", doc.Versions["2.0.0-beta.1"])
	}
	delete(full["versions"].(map[string]any), "2.0.0-beta.1")
	delete(full["dist-tags"].(map[string]any), "next")
	body, _ = json.Marshal(full)
	mustDo(t, 201, "PUT", a+"/npm/js-local/my-lib/-rev/"+doc.Rev, string(body), admin)
	mustDo(t, 200, "DELETE", a+"/npm/js-local/my-lib/-/my-lib-2.0.0-beta.1.tgz/-rev/"+doc.Rev, "", admin)
	mustDo(t, 200, "GET", b+"/npm/js-local/my-lib", "", nil).json(t, reset(&doc))
	if len(doc.Versions) != 1 || doc.DistTags["next"] != "" {
		t.Errorf("after unpublish = %+v", doc)
	}

	// Scoped packages, by @scope/name and @scope%2fname.
	scoped := []byte("scoped tarball")
	mustDo(t, 201, "PUT", a+"/npm/js-local/@example%2futil", npmPublish("@example/util", "0.1.0", scoped, map[string]string{"latest": "0.1.0"}), admin)
	mustDo(t, 200, "GET", b+"/npm/js/@example/util", "", nil).json(t, reset(&doc))
	if doc.Versions["0.1.0"].Dist.Tarball != b+"/npm/js/@example/util/-/util-0.1.0.tgz" {
		t.Errorf("scoped tarball URL = %s", doc.Versions["0.1.0"].Dist.Tarball)
	}
	if r := mustDo(t, 200, "GET", doc.Versions["0.1.0"].Dist.Tarball, "", nil); !bytes.Equal(r.body, scoped) {
		t.Error("scoped tarball differs")
	}
	mustDo(t, 200, "GET", a+"/npm/js/@example%2futil", "", nil)

	// The remote serves the upstream's packument with its own tarball URLs and caches each tarball once.
	mustDo(t, 200, "GET", a+"/npm/js-remote/left-pad", "", nil).json(t, reset(&doc))
	if doc.DistTags["latest"] != "1.1.0" || doc.Versions["1.0.0"].Dist.Tarball != a+"/npm/js-remote/left-pad/-/left-pad-1.0.0.tgz" {
		t.Fatalf("remote packument = %+v", doc)
	}
	for _, n := range []string{a, b, a} {
		if r := mustDo(t, 200, "GET", n+"/npm/js/left-pad/-/left-pad-1.0.0.tgz", "", nil); !bytes.Equal(r.body, leftPad) {
			t.Error("remote tarball differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("upstream tarball fetched %d times", hits.Load())
	}
	// A tarball that does not match the upstream's integrity is refused and not stored.
	if r := do(t, "GET", a+"/npm/js-remote/left-pad/-/left-pad-1.1.0.tgz", nil, nil); r.code != 502 {
		t.Errorf("tampered tarball = %d", r.code)
	}
	mustDo(t, 404, "GET", a+"/npm/js-remote/nope", "", nil)
	// The virtual repository merges packages: the local one first.
	mustDo(t, 200, "GET", a+"/npm/js/left-pad", "", nil).json(t, reset(&doc))
	if len(doc.Versions) != 2 {
		t.Errorf("virtual remote packument = %+v", doc)
	}
	// Remote repositories take no publishes.
	mustDo(t, 405, "PUT", a+"/npm/js-remote/my-lib", npmPublish("my-lib", "3.0.0", tgz, nil), admin)

	// whoami names the caller.
	var who struct{ Username string }
	mustDo(t, 200, "GET", a+"/npm/js/-/whoami", "", admin).json(t, &who)
	if who.Username == "" {
		t.Error("whoami")
	}
	mustDo(t, 401, "GET", a+"/npm/js/-/whoami", "", nil)

	// npm audit and the gate use the advisory database.
	feed := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"),
		malRecordJSON("MAL-2026-0001", "evil-lib"))
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=npm", string(feed), admin)
	lodash := []byte("lodash 4.17.20")
	mustDo(t, 201, "PUT", a+"/npm/js-local/lodash", npmPublish("lodash", "4.17.20", lodash, map[string]string{"latest": "4.17.20"}), admin)
	var audit map[string][]struct {
		URL                string `json:"url"`
		Severity           string `json:"severity"`
		VulnerableVersions string `json:"vulnerable_versions"`
	}
	mustDo(t, 200, "POST", b+"/npm/js/-/npm/v1/security/advisories/bulk", `{"lodash":["4.17.20","4.17.21"],"my-lib":["1.0.0"]}`, nil).json(t, &audit)
	if len(audit["lodash"]) != 1 || audit["lodash"][0].VulnerableVersions != "4.17.20" || audit["lodash"][0].Severity != "high" ||
		!strings.Contains(audit["lodash"][0].URL, "GHSA-35jh-r3h4-6jhm") || len(audit["my-lib"]) != 0 {
		t.Errorf("audit = %+v", audit)
	}
	r := do(t, "GET", b+"/npm/js/lodash/-/lodash-4.17.20.tgz", nil, nil)
	if r.code != 403 || !strings.Contains(string(r.body), "CVE-2021-23337") {
		t.Errorf("vulnerable tarball = %d %s", r.code, r.body)
	}
	// A known malicious package is refused through the virtual repository, though it has no severity.
	evil := []byte("evil-lib 1.0.0")
	mustDo(t, 201, "PUT", a+"/npm/js-local/evil-lib", npmPublish("evil-lib", "1.0.0", evil, map[string]string{"latest": "1.0.0"}), admin)
	r = do(t, "GET", b+"/npm/js/evil-lib/-/evil-lib-1.0.0.tgz", nil, nil)
	if r.code != 403 || !strings.Contains(string(r.body), "MAL-2026-0001 (known malicious package)") {
		t.Errorf("malicious tarball = %d %s", r.code, r.body)
	}

	// Unpublishing the whole package needs delete.
	mustDo(t, 200, "DELETE", a+"/npm/js-local/my-lib/-rev/"+doc.Rev, "", admin)
	mustDo(t, 404, "GET", b+"/npm/js-local/my-lib", "", nil)
}

// TestNpmLatestAndHousekeeping checks that "latest" falls back to the highest release when its version goes, that
// the portal hides the _npm documents, and that cleanup never plans them.
func TestNpmLatestAndHousekeeping(t *testing.T) {
	u := cluster(t, 1)[0].url
	createRepo(t, u, `{"name":"pkgs","format":"npm","kind":"local","anonymousRead":true,
		"cleanup":{"rules":[{"name":"all","paths":["**"],"action":"cleanup","maxSize":"1B","allowDeleteLatest":true}]}}`)
	for _, v := range []string{"1.0.0", "1.2.0", "2.0.0-rc.1"} {
		mustDo(t, 201, "PUT", u+"/npm/pkgs/moving", npmPublish("moving", v, []byte("moving "+v), map[string]string{"latest": v}), admin)
	}
	mustDo(t, 200, "PUT", u+"/npm/pkgs/-/package/moving/dist-tags/latest", `"1.2.0"`, admin)

	// Unpublish 1.2.0, which latest names: latest moves to 1.0.0, the highest release left (not the rc).
	var doc npmDoc
	mustDo(t, 200, "GET", u+"/npm/pkgs/moving", "", admin).json(t, reset(&doc))
	var full map[string]any
	mustDo(t, 200, "GET", u+"/npm/pkgs/moving", "", admin).json(t, &full)
	delete(full["versions"].(map[string]any), "1.2.0")
	body, _ := json.Marshal(full)
	mustDo(t, 201, "PUT", u+"/npm/pkgs/moving/-rev/"+doc.Rev, string(body), admin)
	mustDo(t, 200, "GET", u+"/npm/pkgs/moving", "", nil).json(t, reset(&doc))
	if doc.DistTags["latest"] != "1.0.0" || len(doc.Versions) != 2 {
		t.Errorf("after unpublishing latest = %+v", doc.DistTags)
	}

	var tree struct{ Entries []struct{ Name string } }
	mustDo(t, 200, "GET", u+"/api/v1/repositories/pkgs/tree?path=moving", "", admin).json(t, &tree)
	if len(tree.Entries) != 1 || tree.Entries[0].Name != "-" {
		t.Errorf("package folder = %+v", tree)
	}

	var pv struct{ Candidates []struct{ Path string } }
	mustDo(t, 200, "GET", u+"/api/v1/repositories/pkgs/cleanup/preview", "", admin).json(t, &pv)
	if len(pv.Candidates) == 0 {
		t.Fatal("cleanup plans nothing")
	}
	for _, c := range pv.Candidates {
		if strings.Contains(c.Path, "/_npm/") {
			t.Errorf("cleanup plans %s", c.Path)
		}
	}
}

// TestNpmRemoteRefresh covers a remote packument refreshed after its metadata TTL: each node parses a cached
// packument once (the parsed-document cache), and the refreshed document, written by either node, replaces it on
// both, so a version published upstream since is served.
func TestNpmRemoteRefresh(t *testing.T) {
	var latest atomic.Value
	latest.Store("1.0.0")
	var fetches atomic.Int32
	upstream := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/fresh-lib" {
			http.NotFound(w, r)
			return
		}
		fetches.Add(1)
		versions := map[string]any{}
		for _, v := range []string{"1.0.0", "2.0.0"} {
			versions[v] = map[string]any{"name": "fresh-lib", "version": v, "dist": npmDist([]byte("fresh-lib " + v))}
			if v == latest.Load() {
				break
			}
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"name": "fresh-lib", "dist-tags": map[string]string{"latest": latest.Load().(string)},
			"versions": versions})
	})))
	defer upstream.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"fresh","format":"npm","kind":"remote","anonymousRead":true,"remote":{"url":"`+upstream.URL+`","metadataTTL":"1s"}}`)

	var doc npmDoc
	for _, u := range []string{a, b, a, b} {
		mustDo(t, 200, "GET", u+"/npm/fresh/fresh-lib", "", nil).json(t, reset(&doc))
		if doc.DistTags["latest"] != "1.0.0" || len(doc.Versions) != 1 {
			t.Fatalf("before the refresh, %s serves %+v", u, doc.DistTags)
		}
	}
	if n := fetches.Load(); n != 1 {
		t.Errorf("upstream fetched %d times within the TTL, want 1", n)
	}

	latest.Store("2.0.0")
	time.Sleep(1100 * time.Millisecond)
	mustDo(t, 200, "GET", a+"/npm/fresh/fresh-lib", "", nil).json(t, reset(&doc)) // node a refreshes
	if doc.DistTags["latest"] != "2.0.0" || len(doc.Versions) != 2 {
		t.Errorf("after the TTL, node a serves %+v", doc.DistTags)
	}
	mustDo(t, 200, "GET", b+"/npm/fresh/fresh-lib", "", nil).json(t, reset(&doc)) // node b reads a's refresh
	if doc.DistTags["latest"] != "2.0.0" || len(doc.Versions) != 2 {
		t.Errorf("after node a's refresh, node b serves %+v", doc.DistTags)
	}
	if n := fetches.Load(); n != 2 {
		t.Errorf("upstream fetched %d times, want 2", n)
	}
}

// TestNpmWriteSafety covers concurrent writes to one package, revisions, request limits, tag validation, local
// packages shadowing remote ones in a virtual repository, and deprecation keeping the upload time.
func TestNpmWriteSafety(t *testing.T) {
	remoteTgz := []byte("public private-lib 9.0.0")
	upstream := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/private-lib":
			d := npmDist(remoteTgz)
			d["tarball"] = "http://" + r.Host + "/private-lib/-/private-lib-9.0.0.tgz"
			_ = json.NewEncoder(w).Encode(map[string]any{"name": "private-lib", "dist-tags": map[string]string{"latest": "9.0.0"},
				"versions": map[string]any{"9.0.0": map[string]any{"name": "private-lib", "version": "9.0.0", "dist": d}}})
		case "/private-lib/-/private-lib-9.0.0.tgz":
			_, _ = w.Write(remoteTgz)
		default:
			http.NotFound(w, r)
		}
	})))
	defer upstream.Close()
	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"own","format":"npm","kind":"local","local":{"maxUploadSize":1024}}`)
	createRepo(t, u, `{"name":"pub","format":"npm","kind":"remote","remote":{"url":"`+upstream.URL+`"}}`)
	createRepo(t, u, `{"name":"all","format":"npm","kind":"virtual","virtual":{"members":["pub","own"],"defaultDeploy":"own"}}`)
	mustDo(t, 201, "PUT", u+"/npm/own/private-lib", npmPublish("private-lib", "1.0.0", []byte("v1"), map[string]string{"latest": "1.0.0"}), admin)

	// Many writers on one package, more than the pool has connections: all finish.
	var wg sync.WaitGroup
	codes := make(chan int, 30)
	for i := range 30 {
		wg.Go(func() {
			codes <- do(t, "PUT", u+"/npm/own/-/package/private-lib/dist-tags/t"+strconv.Itoa(i), strings.NewReader(`"1.0.0"`), admin).code
		})
	}
	wg.Wait()
	close(codes)
	for c := range codes {
		if c != 200 {
			t.Fatalf("concurrent dist-tag = %d", c)
		}
	}

	// A local package hides the remote's versions of the same name in the virtual repository.
	var doc npmDoc
	mustDo(t, 200, "GET", u+"/npm/all/private-lib", "", admin).json(t, reset(&doc))
	if len(doc.Versions) != 1 || doc.DistTags["latest"] != "1.0.0" {
		t.Errorf("virtual merged a public package into a private one: %+v", doc.DistTags)
	}
	mustDo(t, 404, "GET", u+"/npm/all/private-lib/-/private-lib-9.0.0.tgz", "", admin)
	mustDo(t, 200, "GET", u+"/npm/pub/private-lib/-/private-lib-9.0.0.tgz", "", admin) // the remote itself still serves it
	// Also for a caller who may read the virtual and remote repositories but not the local one.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"outsider","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"outsider","repositories":["all","pub"],
		"grants":[{"user":"outsider","actions":["read"]}]}`, admin)
	outsider := bearerOf(newKey(t, u, "outsider"))
	mustDo(t, 404, "GET", u+"/npm/all/private-lib", "", outsider)
	mustDo(t, 404, "GET", u+"/npm/all/private-lib/-/private-lib-9.0.0.tgz", "", outsider)

	// A document read before a publish cannot unpublish the new version.
	mustDo(t, 200, "GET", u+"/npm/own/private-lib", "", admin).json(t, reset(&doc))
	stale := doc.Rev
	var full map[string]any
	mustDo(t, 200, "GET", u+"/npm/own/private-lib", "", admin).json(t, &full)
	mustDo(t, 201, "PUT", u+"/npm/own/private-lib", npmPublish("private-lib", "1.1.0", []byte("v1.1"), nil), admin)
	full["versions"].(map[string]any)["1.0.0"].(map[string]any)["deprecated"] = "old"
	body, _ := json.Marshal(full)
	mustDo(t, 409, "PUT", u+"/npm/own/private-lib/-rev/"+stale, string(body), admin)
	mustDo(t, 200, "GET", u+"/npm/own/private-lib", "", admin).json(t, reset(&doc))
	if len(doc.Versions) != 2 || doc.Rev == stale {
		t.Fatalf("after a stale write: %d versions, rev %s", len(doc.Versions), doc.Rev)
	}

	// Through the virtual repository a write never unpublishes; deprecation keeps the upload time.
	var before time.Time
	if err := n.app.Pool.QueryRow(context.Background(), `SELECT updated_at FROM artifacts WHERE path = 'private-lib/-/private-lib-1.0.0.tgz'`).Scan(&before); err != nil {
		t.Fatal(err)
	}
	full = nil
	mustDo(t, 200, "GET", u+"/npm/all/private-lib", "", admin).json(t, &full)
	mustDo(t, 200, "GET", u+"/npm/all/private-lib", "", admin).json(t, reset(&doc))
	delete(full["versions"].(map[string]any), "1.1.0")
	full["versions"].(map[string]any)["1.0.0"].(map[string]any)["deprecated"] = "use 1.1.0"
	body, _ = json.Marshal(full)
	mustDo(t, 201, "PUT", u+"/npm/all/private-lib/-rev/"+doc.Rev, string(body), admin)
	mustDo(t, 200, "GET", u+"/npm/own/private-lib", "", admin).json(t, reset(&doc))
	if len(doc.Versions) != 2 || doc.Versions["1.0.0"].Deprecated != "use 1.1.0" {
		t.Errorf("through the virtual repository: %+v", doc.Versions)
	}
	var after time.Time
	if err := n.app.Pool.QueryRow(context.Background(), `SELECT updated_at FROM artifacts WHERE path = 'private-lib/-/private-lib-1.0.0.tgz'`).Scan(&after); err != nil {
		t.Fatal(err)
	}
	if !after.Equal(before) {
		t.Errorf("deprecation moved updated_at from %v to %v", before, after)
	}

	// Tags that read as versions or ranges are refused; exact versions win over tags.
	mustDo(t, 400, "PUT", u+"/npm/own/-/package/private-lib/dist-tags/v2", `"1.0.0"`, admin)
	mustDo(t, 400, "PUT", u+"/npm/own/-/package/private-lib/dist-tags/1.1.0", `"1.0.0"`, admin)
	mustDo(t, 400, "PUT", u+"/npm/own/private-lib", npmPublish("private-lib", "1.2.0", []byte("v1.2"), map[string]string{"^1": "1.2.0"}), admin)

	// Limits: tarballs over the repository's upload limit, corrupt base64.
	mustDo(t, 413, "PUT", u+"/npm/own/big", npmPublish("big", "1.0.0", bytes.Repeat([]byte("x"), 4096), nil), admin)
	corrupt := strings.Replace(npmPublish("bad", "1.0.0", []byte("abc"), nil), base64.StdEncoding.EncodeToString([]byte("abc")), "!!!!", 1)
	mustDo(t, 400, "PUT", u+"/npm/own/bad", corrupt, admin)
	mustDo(t, 400, "PUT", u+"/npm/own/bad", `{"name":"bad","_attachments":{"bad-1.0.0.tgz":{"data":42}}}`, admin)
}

// TestNpmRetriedPublish: where overwrites are allowed, publishing the same tarball again (a client retrying a
// publish whose commit it never saw acknowledged) stores the same file again unchanged, keeping its publish time:
// no overwrite is recorded (no event, no export, no usage). Another tarball for the version overwrites it.
func TestNpmRetriedPublish(t *testing.T) {
	n := cluster(t, 1)[0]
	ctx := context.Background()
	createRepo(t, n.url, `{"name":"ow","format":"npm","kind":"local","local":{"allowOverwrite":true}}`)
	state := func() (updated, published time.Time, deltas int) {
		t.Helper()
		if err := n.app.Pool.QueryRow(ctx, `SELECT updated_at, published_at, (SELECT count(*) FROM repository_usage_delta)
			FROM artifacts WHERE path LIKE 'retried/%.tgz'`).Scan(&updated, &published, &deltas); err != nil {
			t.Fatal(err)
		}
		return updated, published, deltas
	}
	tgz := []byte("retried 1.0.0 tarball")
	mustDo(t, 201, "PUT", n.url+"/npm/ow/retried", npmPublish("retried", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), admin)
	u0, p0, d0 := state()
	time.Sleep(20 * time.Millisecond)
	mustDo(t, 201, "PUT", n.url+"/npm/ow/retried", npmPublish("retried", "1.0.0", tgz, map[string]string{"latest": "1.0.0"}), admin)
	if u, p, d := state(); !u.Equal(u0) || !p.Equal(p0) || d != d0 {
		t.Errorf("the same tarball again changed the file: updated %v -> %v, published %v -> %v, usage deltas %d -> %d",
			u0, u, p0, p, d0, d)
	}
	mustDo(t, 201, "PUT", n.url+"/npm/ow/retried", npmPublish("retried", "1.0.0", []byte("other bytes"), nil), admin)
	if u, _, _ := state(); u.Equal(u0) {
		t.Error("another tarball for the version did not overwrite it")
	}
}
