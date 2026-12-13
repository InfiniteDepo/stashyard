// SPDX-License-Identifier: Apache-2.0

//go:build ha

package ha

import (
	"bytes"
	"crypto/sha1" // #nosec G505 -- npm's shasum and Maven's checksum
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"net/http"
	"slices"
	"testing"
)

// Cross-node freshness (requirements §5): format metadata changed through node 1 is current when read through
// node 2 right away, though node 2 read (and could have cached) the previous state just before.

// mustOK runs a request and fails the test unless it gets want.
func mustOK(t *testing.T, want int, method, url string, body []byte, hdr map[string]string) []byte {
	t.Helper()
	var r *bytes.Reader
	if body != nil {
		r = bytes.NewReader(body)
	}
	var code int
	var b []byte
	if r == nil {
		code, b = do(t, method, url, nil, hdr)
	} else {
		code, b = do(t, method, url, r, hdr)
	}
	if code != want {
		t.Fatalf("%s %s: %d, want %d: %.300s", method, url, code, want, b)
	}
	return b
}

func withHeader(h map[string]string, k, v string) map[string]string {
	m := map[string]string{k: v}
	for hk, hv := range h {
		m[hk] = hv
	}
	return m
}

// npmPublishBody is what npm publish sends for one version.
func npmPublishBody(name, version string, tgz []byte, tags map[string]string) []byte {
	s1 := sha1.Sum(tgz) // #nosec G401 -- npm's shasum
	s512 := sha512.Sum512(tgz)
	doc := map[string]any{
		"name": name, "dist-tags": tags,
		"versions": map[string]any{version: map[string]any{
			"name": name, "version": version, "license": "MIT",
			"dist": map[string]string{"shasum": hex.EncodeToString(s1[:]),
				"integrity": "sha512-" + base64.StdEncoding.EncodeToString(s512[:])},
		}},
		"_attachments": map[string]any{name + "-" + version + ".tgz": map[string]any{
			"content_type": "application/octet-stream", "data": base64.StdEncoding.EncodeToString(tgz), "length": len(tgz),
		}},
	}
	b, _ := json.Marshal(doc)
	return b
}

type packument struct {
	DistTags map[string]string `json:"dist-tags"`
	Versions map[string]any    `json:"versions"`
}

// TestFreshnessNpm: a publish and dist-tag changes through node 1 show in the packument and dist-tags read through
// node 2 at once, directly and through a virtual repository.
func TestFreshnessNpm(t *testing.T) {
	local := unique("npm")
	virtual := local + "-v"
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"npm","kind":"local","anonymousRead":true}`, local))
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"npm","kind":"virtual","anonymousRead":true,"virtual":{"members":[%q]}}`, virtual, local))
	const pkg = "fresh-lib"
	read := func(repo string) packument {
		t.Helper()
		var p packument
		if err := json.Unmarshal(mustOK(t, 200, "GET", node2+"/npm/"+repo+"/"+pkg, nil, nil), &p); err != nil {
			t.Fatal(err)
		}
		return p
	}
	check := func(what string, ok func(packument) bool) {
		t.Helper()
		for _, repo := range []string{local, virtual} {
			if p := read(repo); !ok(p) {
				t.Errorf("%s: node 2 serves a stale packument from %s: %+v", what, repo, p)
			}
		}
	}

	mustOK(t, 201, "PUT", node1+"/npm/"+local+"/"+pkg, npmPublishBody(pkg, "1.0.0", []byte("1.0.0 tarball"), map[string]string{"latest": "1.0.0"}), admin)
	check("first publish", func(p packument) bool { return p.DistTags["latest"] == "1.0.0" })

	mustOK(t, 201, "PUT", node1+"/npm/"+local+"/"+pkg, npmPublishBody(pkg, "1.1.0", []byte("1.1.0 tarball"), map[string]string{"latest": "1.1.0"}), admin)
	check("second publish", func(p packument) bool { return p.DistTags["latest"] == "1.1.0" && len(p.Versions) == 2 })

	mustOK(t, 200, "PUT", node1+"/npm/"+local+"/-/package/"+pkg+"/dist-tags/beta", []byte(`"1.0.0"`), withHeader(admin, "Content-Type", "application/json"))
	check("dist-tag added", func(p packument) bool { return p.DistTags["beta"] == "1.0.0" })
	var tags map[string]string
	if err := json.Unmarshal(mustOK(t, 200, "GET", node2+"/npm/"+virtual+"/-/package/"+pkg+"/dist-tags", nil, nil), &tags); err != nil {
		t.Fatal(err)
	}
	if tags["beta"] != "1.0.0" || tags["latest"] != "1.1.0" {
		t.Errorf("dist-tags through node 2: %v", tags)
	}

	mustOK(t, 200, "PUT", node1+"/npm/"+local+"/-/package/"+pkg+"/dist-tags/latest", []byte(`"1.0.0"`), withHeader(admin, "Content-Type", "application/json"))
	mustOK(t, 200, "DELETE", node1+"/npm/"+local+"/-/package/"+pkg+"/dist-tags/beta", nil, admin)
	check("dist-tag moved and removed", func(p packument) bool { return p.DistTags["latest"] == "1.0.0" && p.DistTags["beta"] == "" })
}

type mavenMetadata struct {
	Versioning struct {
		Latest   string   `xml:"latest"`
		Release  string   `xml:"release"`
		Versions []string `xml:"versions>version"`
	} `xml:"versioning"`
}

// TestFreshnessMaven: a deploy and a delete through node 1 show in maven-metadata.xml (and its checksum) read
// through node 2 at once.
func TestFreshnessMaven(t *testing.T) {
	repo := unique("mvn")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"maven","kind":"local","anonymousRead":true}`, repo))
	base := "/maven/" + repo + "/org/example/fresh/"
	meta := func() mavenMetadata {
		t.Helper()
		b := mustOK(t, 200, "GET", node2+base+"maven-metadata.xml", nil, nil)
		sum := mustOK(t, 200, "GET", node2+base+"maven-metadata.xml.sha1", nil, nil)
		s1 := sha1.Sum(b) // #nosec G401 -- Maven's checksum
		if string(sum) != hex.EncodeToString(s1[:]) {
			t.Errorf("maven-metadata.xml.sha1 through node 2 does not match the metadata it serves")
		}
		var m mavenMetadata
		if err := xml.Unmarshal(b, &m); err != nil {
			t.Fatalf("%v\n%s", err, b)
		}
		return m
	}
	deploy := func(v string) {
		t.Helper()
		mustOK(t, 201, "PUT", node1+base+v+"/fresh-"+v+".pom", []byte("<project/>"), admin)
		mustOK(t, 201, "PUT", node1+base+v+"/fresh-"+v+".jar", []byte("jar "+v), admin)
	}

	deploy("1.0")
	if m := meta(); m.Versioning.Latest != "1.0" {
		t.Fatalf("after the first deploy: %+v", m)
	}
	deploy("1.1")
	if m := meta(); m.Versioning.Latest != "1.1" || m.Versioning.Release != "1.1" || !slices.Contains(m.Versioning.Versions, "1.1") {
		t.Errorf("node 2 serves stale metadata after a deploy through node 1: %+v", m)
	}
	mustOK(t, 204, "DELETE", node1+base+"1.1/fresh-1.1.jar", nil, admin)
	mustOK(t, 204, "DELETE", node1+base+"1.1/fresh-1.1.pom", nil, admin)
	if m := meta(); m.Versioning.Latest != "1.0" || slices.Contains(m.Versioning.Versions, "1.1") {
		t.Errorf("node 2 serves stale metadata after a delete through node 1: %+v", m)
	}
}

// TestFreshnessOCI: a push and a retag through node 1 show in the tag list and the manifest read through node 2 at
// once.
func TestFreshnessOCI(t *testing.T) {
	const manifestType = "application/vnd.oci.image.manifest.v1+json"
	repo := unique("oci")
	createRepo(t, fmt.Sprintf(`{"name":%q,"format":"docker","kind":"local","anonymousRead":true,"local":{"allowOverwrite":true}}`, repo))
	name := repo + "/team/app"
	blob := func(content []byte) string {
		t.Helper()
		sum := sha256.Sum256(content)
		d := "sha256:" + hex.EncodeToString(sum[:])
		mustOK(t, 201, "POST", node1+"/v2/"+name+"/blobs/uploads/?digest="+d, content, admin)
		return d
	}
	image := func(config string) ([]byte, string) {
		t.Helper()
		cfg := []byte(config)
		layer := []byte("layer of " + config)
		m, _ := json.Marshal(map[string]any{
			"schemaVersion": 2, "mediaType": manifestType,
			"config": map[string]any{"mediaType": "application/vnd.oci.image.config.v1+json", "digest": blob(cfg), "size": len(cfg)},
			"layers": []map[string]any{{"mediaType": "application/vnd.oci.image.layer.v1.tar+gzip", "digest": blob(layer), "size": len(layer)}},
		})
		sum := sha256.Sum256(m)
		return m, "sha256:" + hex.EncodeToString(sum[:])
	}
	push := func(m []byte, tag string) {
		t.Helper()
		mustOK(t, 201, "PUT", node1+"/v2/"+name+"/manifests/"+tag, m, withHeader(admin, "Content-Type", manifestType))
	}
	tagsOn2 := func() []string {
		t.Helper()
		var l struct{ Tags []string }
		if err := json.Unmarshal(mustOK(t, 200, "GET", node2+"/v2/"+name+"/tags/list", nil, nil), &l); err != nil {
			t.Fatal(err)
		}
		return l.Tags
	}
	digestOn2 := func(tag string) string {
		t.Helper()
		code, b := do(t, "GET", node2+"/v2/"+name+"/manifests/"+tag, nil, map[string]string{"Accept": manifestType})
		if code != http.StatusOK {
			return fmt.Sprintf("status %d", code)
		}
		sum := sha256.Sum256(b)
		return "sha256:" + hex.EncodeToString(sum[:])
	}

	m1, d1 := image(`{"os":"linux","variant":"one"}`)
	push(m1, "v1")
	if tags := tagsOn2(); !slices.Equal(tags, []string{"v1"}) || digestOn2("v1") != d1 {
		t.Fatalf("after the first push: tags %v, v1 = %s", tags, digestOn2("v1"))
	}

	// Push a new image as v2 and move v1 to it.
	m2, d2 := image(`{"os":"linux","variant":"two"}`)
	push(m2, "v2")
	push(m2, "v1")
	if tags := tagsOn2(); !slices.Equal(tags, []string{"v1", "v2"}) {
		t.Errorf("node 2 lists stale tags after a push through node 1: %v", tags)
	}
	if got := digestOn2("v1"); got != d2 {
		t.Errorf("node 2 serves a stale manifest for the retagged v1: %s, want %s", got, d2)
	}
	if got := digestOn2(d1); got != d1 {
		t.Errorf("the first image by digest: %s", got)
	}
	if code, _ := do(t, "HEAD", node2+"/v2/"+name+"/manifests/v2", nil, map[string]string{"Accept": manifestType}); code != http.StatusOK {
		t.Errorf("HEAD v2 through node 2: %d", code)
	}
}
