// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

func swiftZip(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// swiftPublish is the multipart body swift package-registry publish sends, and its content type.
func swiftPublish(t *testing.T, archive []byte, metadata string, extra ...string) (string, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fw, err := mw.CreateFormFile("source-archive", "LinkedList.zip")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(archive)
	if metadata != "" {
		_ = mw.WriteField("metadata", metadata)
	}
	for _, name := range extra {
		_ = mw.WriteField(name, "x")
	}
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String(), mw.FormDataContentType()
}

// TestSwiftRepository covers publishing, immutability, release lists, release metadata, manifests (with an
// alternative for a Swift version), archives, identifier lookup, a registry remote (documents cached, archives
// fetched once and checked against the release's checksum), a virtual repository without remote releases of a
// locally hosted package (also nested), a path-limited reader, login and deletes.
func TestSwiftRepository(t *testing.T) {
	var archiveHits atomic.Int32
	remoteZip := swiftZip(t, map[string]string{"lib/Package.swift": "// swift-tools-version:5.9\nlet remote = 1\n"})
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Accept") != "application/vnd.swift.registry.v1+json" && r.Header.Get("Accept") != "application/vnd.swift.registry.v1+zip" {
			http.Error(w, "missing Accept", http.StatusBadRequest)
			return
		}
		release := func(id, v, sum string) string {
			return `{"id":"` + id + `","version":"` + v + `","resources":[{"name":"source-archive","type":"application/zip","checksum":"` + sum +
				`"}],"metadata":{"description":"upstream"}}`
		}
		switch r.URL.Path {
		case "/remote/lib":
			// Two pages, as registries may page their release lists.
			if r.URL.Query().Get("page") == "2" {
				_, _ = w.Write([]byte(`{"releases":{"0.9.0":{"url":"x"}}}`))
				return
			}
			w.Header().Set("Link", `<`+"/remote/lib?page=2"+`>; rel="next"`)
			_, _ = w.Write([]byte(`{"releases":{"1.0.0":{"url":"x"},"1.1.0":{"url":"x"},"2.0.0":{"url":"x","problem":{"status":410}}}}`))
		case "/remote/lib/1.0.0":
			_, _ = w.Write([]byte(release("remote.lib", "1.0.0", sha256Hex(remoteZip))))
		case "/remote/lib/1.1.0":
			_, _ = w.Write([]byte(release("remote.lib", "1.1.0", strings.Repeat("0", 64))))
		case "/remote/lib/1.0.0.zip", "/remote/lib/1.1.0.zip":
			archiveHits.Add(1)
			_, _ = w.Write(remoteZip)
		case "/mona/linkedlist":
			// The upstream also has the locally hosted package: never offered through the virtual repository.
			_, _ = w.Write([]byte(`{"releases":{"9.0.0":{"url":"x"}}}`))
		case "/mona/linkedlist/9.0.0":
			_, _ = w.Write([]byte(release("mona.LinkedList", "9.0.0", sha256Hex(remoteZip))))
		case "/mona/linkedlist/9.0.0.zip":
			_, _ = w.Write(remoteZip)
		case "/identifiers":
			switch r.URL.Query().Get("url") {
			case "https://github.com/example-org/lib":
				_, _ = w.Write([]byte(`{"identifiers":["remote.lib"]}`))
				return
			case "git@github.com:mona/LinkedList.git":
				// The upstream claims the local package's source repository for a package of its own.
				_, _ = w.Write([]byte(`{"identifiers":["acme.lib"]}`))
				return
			}
			http.NotFound(w, r)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"swift-local","format":"swift","kind":"local"}`)
	createRepo(t, a, `{"name":"swift-remote","format":"swift","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, a, `{"name":"swifts","format":"swift","kind":"virtual","virtual":{"members":["swift-local","swift-remote"],"defaultDeploy":"swift-local"}}`)

	mustDo(t, 401, "POST", b+"/swift/swifts/login", "", nil)
	if r := mustDo(t, 200, "POST", b+"/swift/swifts/login", "", admin); r.hdr.Get("Content-Version") != "1" {
		t.Errorf("Content-Version = %q", r.hdr.Get("Content-Version"))
	}
	mustDo(t, 415, "GET", b+"/swift/swifts/mona/LinkedList", "", map[string]string{"Accept": "application/vnd.swift.registry.v2+json", "Authorization": admin["Authorization"]})

	// Publishing through the virtual repository.
	archive := swiftZip(t, map[string]string{
		"LinkedList/Package.swift":              "// swift-tools-version:5.9\nimport PackageDescription\n",
		"LinkedList/Package@swift-5.8.swift":    "// swift-tools-version:5.8\nimport PackageDescription\n",
		"LinkedList/Sources/LinkedList/a.swift": "public struct LinkedList {}\n",
	})
	meta := `{"description":"A linked list","repositoryURLs":["https://github.com/mona/LinkedList.git"]}`
	body, ctype := swiftPublish(t, archive, meta)
	put := a + "/swift/swifts/mona/LinkedList/1.0.0"
	hdr := map[string]string{"Content-Type": ctype, "Authorization": admin["Authorization"]}
	mustDo(t, 401, "PUT", put, body, map[string]string{"Content-Type": ctype})
	if r := mustDo(t, 201, "PUT", put, body, hdr); r.hdr.Get("Location") != a+"/swift/swifts/mona/linkedlist/1.0.0" {
		t.Errorf("Location = %q", r.hdr.Get("Location"))
	}
	mustDo(t, 201, "PUT", put, body, hdr) // the same archive again
	other, octype := swiftPublish(t, swiftZip(t, map[string]string{"LinkedList/Package.swift": "// changed\n"}), "")
	hdr["Content-Type"] = octype
	if r := mustDo(t, 409, "PUT", put, other, hdr); r.hdr.Get("Content-Type") != "application/problem+json" {
		t.Errorf("conflict type = %q", r.hdr.Get("Content-Type"))
	}
	bad, bctype := swiftPublish(t, swiftZip(t, map[string]string{"README.md": "no manifest"}), "")
	hdr["Content-Type"] = bctype
	mustDo(t, 400, "PUT", a+"/swift/swifts/mona/LinkedList/1.1.0", bad, hdr)
	signed, sctype := swiftPublish(t, archive, meta, "source-archive-signature")
	hdr["Content-Type"] = sctype
	mustDo(t, 400, "PUT", a+"/swift/swifts/mona/LinkedList/1.1.0", signed, hdr)
	mustDo(t, 404, "PUT", a+"/swift/swifts/mona/LinkedList/1.0", body, hdr)
	mustDo(t, 404, "PUT", a+"/swift/swifts/_swift/x/1.0.0", body, hdr)
	mustDo(t, 405, "PUT", a+"/swift/swift-remote/mona/LinkedList/1.0.0", body, hdr)

	var rels struct {
		Releases map[string]struct {
			URL string `json:"url"`
		} `json:"releases"`
	}
	r := mustDo(t, 200, "GET", b+"/swift/swift-local/mona/linkedlist", "", admin)
	r.json(t, &rels)
	if len(rels.Releases) != 1 || rels.Releases["1.0.0"].URL != b+"/swift/swift-local/mona/linkedlist/1.0.0" ||
		r.hdr.Get("Link") != "<"+b+`/swift/swift-local/mona/linkedlist/1.0.0>; rel="latest-version"` {
		t.Errorf("releases = %+v, Link %q", rels, r.hdr.Get("Link"))
	}
	var rel struct {
		ID        string `json:"id"`
		Resources []struct {
			Name, Checksum string
		} `json:"resources"`
		Metadata map[string]any `json:"metadata"`
	}
	mustDo(t, 200, "GET", b+"/swift/swifts/mona/LinkedList/1.0.0", "", admin).json(t, &rel)
	if rel.ID != "mona.linkedlist" || len(rel.Resources) != 1 || rel.Resources[0].Checksum != sha256Hex(archive) || rel.Metadata["description"] != "A linked list" {
		t.Errorf("release = %+v", rel)
	}
	r = mustDo(t, 200, "GET", b+"/swift/swifts/mona/LinkedList/1.0.0/Package.swift", "", admin)
	if string(r.body) != "// swift-tools-version:5.9\nimport PackageDescription\n" || r.hdr.Get("Content-Type") != "text/x-swift" ||
		!strings.Contains(r.hdr.Get("Link"), `filename="Package@swift-5.8.swift"; swift-tools-version="5.8"`) {
		t.Errorf("manifest = %q, Link %q", r.body, r.hdr.Get("Link"))
	}
	if r := mustDo(t, 200, "GET", b+"/swift/swifts/mona/LinkedList/1.0.0/Package.swift?swift-version=5.8", "", admin); !strings.Contains(string(r.body), "5.8") {
		t.Errorf("alternative manifest = %q", r.body)
	}
	noRedirect := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	req, _ := http.NewRequest(http.MethodGet, b+"/swift/swifts/mona/LinkedList/1.0.0/Package.swift?swift-version=4", nil)
	req.Header.Set("Authorization", admin["Authorization"])
	if resp, err := noRedirect.Do(req); err != nil || resp.StatusCode != http.StatusSeeOther {
		t.Errorf("a missing alternative = %v, %v", resp, err)
	} else {
		_ = resp.Body.Close()
	}
	r = mustDo(t, 200, "GET", b+"/swift/swifts/mona/LinkedList/1.0.0.zip", "", admin)
	sum, _ := hex.DecodeString(sha256Hex(archive))
	if !bytes.Equal(r.body, archive) || r.hdr.Get("Digest") != "sha-256="+base64.StdEncoding.EncodeToString(sum) {
		t.Errorf("archive differs, Digest %q", r.hdr.Get("Digest"))
	}
	if r := mustDo(t, 200, "GET", b+"/swift/swifts/identifiers?url=git@github.com:mona/LinkedList.git", "", admin); !strings.Contains(string(r.body), `"mona.linkedlist"`) ||
		strings.Contains(string(r.body), "acme") {
		t.Errorf("identifiers = %s", r.body)
	}

	// The remote: documents cached, archives fetched once and checked.
	rels.Releases = nil
	mustDo(t, 200, "GET", a+"/swift/swift-remote/remote/lib", "", admin).json(t, &rels)
	if _, paged := rels.Releases["0.9.0"]; len(rels.Releases) != 3 || !paged {
		t.Errorf("remote releases (both pages, the withdrawn 2.0.0 left out) = %+v", rels)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/swift/swifts/remote/lib/1.0.0.zip", "", admin); !bytes.Equal(r.body, remoteZip) {
			t.Error("remote archive differs")
		}
	}
	mustDo(t, 200, "GET", b+"/swift/swifts/remote/lib/1.0.0/Package.swift", "", admin)
	if archiveHits.Load() != 1 {
		t.Errorf("upstream archive fetched %d times", archiveHits.Load())
	}
	mustDo(t, 502, "GET", b+"/swift/swifts/remote/lib/1.1.0.zip", "", admin) // the checksum differs
	mustDo(t, 404, "GET", b+"/swift/swifts/remote/lib/3.0.0.zip", "", admin)
	if r := mustDo(t, 200, "GET", b+"/swift/swifts/identifiers?url=https://github.com/example-org/lib", "", admin); !strings.Contains(string(r.body), `"remote.lib"`) {
		t.Errorf("remote identifiers = %s", r.body)
	}
	mustDo(t, 404, "GET", b+"/swift/swifts/identifiers?url=https://github.com/example-org/none", "", admin)

	// The virtual repository hides the upstream's releases of the hosted package, also when nested.
	createRepo(t, a, `{"name":"swift-inner","format":"swift","kind":"virtual","virtual":{"members":["swift-remote"]}}`)
	createRepo(t, a, `{"name":"swift-outer","format":"swift","kind":"virtual","virtual":{"members":["swift-local","swift-inner"]}}`)
	for _, v := range []string{"swifts", "swift-outer"} {
		rels.Releases = nil
		mustDo(t, 200, "GET", b+"/swift/"+v+"/mona/linkedlist", "", admin).json(t, &rels)
		if _, evil := rels.Releases["9.0.0"]; evil || len(rels.Releases) != 1 {
			t.Errorf("%s releases (the upstream's 9.0.0 must not appear) = %+v", v, rels)
		}
		mustDo(t, 404, "GET", b+"/swift/"+v+"/mona/linkedlist/9.0.0.zip", "", admin)
		mustDo(t, 200, "GET", b+"/swift/"+v+"/remote/lib", "", admin)
	}
	mustDo(t, 200, "GET", b+"/swift/swift-inner/mona/linkedlist", "", admin) // the upstream's own

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"swiftdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, a, "swiftdev")}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"swift-dev","repositories":["swifts","swift-local","swift-remote"],
		"paths":["remote/**"],"grants":[{"user":"swiftdev","actions":["read"]}]}`, admin)
	mustDo(t, 404, "GET", b+"/swift/swifts/mona/linkedlist", "", dev)
	mustDo(t, 403, "GET", b+"/swift/swifts/mona/linkedlist/1.0.0.zip", "", dev)
	mustDo(t, 200, "GET", b+"/swift/swifts/remote/lib", "", dev)
	mustDo(t, 404, "GET", b+"/swift/swifts/identifiers?url=https://github.com/mona/LinkedList", "", dev)

	// Delete.
	mustDo(t, 401, "DELETE", put, "", nil)
	mustDo(t, 204, "DELETE", put, "", admin)
	mustDo(t, 404, "DELETE", put, "", admin)
	mustDo(t, 404, "GET", b+"/swift/swift-local/mona/linkedlist", "", admin)
	rels.Releases = nil
	mustDo(t, 200, "GET", b+"/swift/swifts/mona/linkedlist", "", admin).json(t, &rels) // the upstream's, no longer hidden
	if _, ok := rels.Releases["9.0.0"]; !ok {
		t.Errorf("releases after the delete = %+v", rels)
	}
}
