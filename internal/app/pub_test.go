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
	"time"
)

// pubArchive is a package archive with pubspec.yaml at its root.
func pubArchive(t *testing.T, pubspec string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, body := range map[string]string{"pubspec.yaml": pubspec, "lib/hello.dart": "const hello = 1;\n"} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// pubUpload is the multipart body dart pub publish sends, and its content type.
func pubUpload(t *testing.T, archive []byte) (string, string) {
	t.Helper()
	var b bytes.Buffer
	mw := multipart.NewWriter(&b)
	fw, err := mw.CreateFormFile("file", "package.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fw.Write(archive)
	if err := mw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String(), mw.FormDataContentType()
}

type pubListing struct {
	Name              string `json:"name"`
	AdvisoriesUpdated string `json:"advisoriesUpdated"`
	Latest            struct {
		Version string `json:"version"`
	} `json:"latest"`
	Versions []struct {
		Version       string         `json:"version"`
		ArchiveURL    string         `json:"archive_url"`
		ArchiveSHA256 string         `json:"archive_sha256"`
		Pubspec       map[string]any `json:"pubspec"`
	} `json:"versions"`
}

func (l pubListing) versions() []string {
	var out []string
	for _, v := range l.Versions {
		out = append(out, v.Version)
	}
	return out
}

// TestPubRepository covers dart pub publish's flow, immutability, listings and downloads, a remote (listings
// cached, archives fetched once and checked against their SHA-256, a broken listing never replacing the cached
// one), a virtual repository without remote versions of a locally hosted package (also nested), a path-limited
// reader, advisories and deletes.
func TestPubRepository(t *testing.T) {
	var broken atomic.Bool
	var archiveHits atomic.Int32
	remoteArchive := pubArchive(t, "name: remote_lib\nversion: 1.0.0\n")
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		own := "http://" + r.Host
		ver := func(name, v, sum string) string {
			return `{"version":"` + v + `","archive_url":"` + own + `/archives/` + name + `-` + v + `.tar.gz","archive_sha256":"` + sum +
				`","pubspec":{"name":"` + name + `","version":"` + v + `"},"published":"2026-01-01T00:00:00Z"}`
		}
		switch r.URL.Path {
		case "/api/packages/remote_lib":
			if r.Header.Get("Accept") != "application/vnd.pub.v2+json" {
				http.Error(w, "wrong Accept", http.StatusNotAcceptable)
				return
			}
			if broken.Load() {
				_, _ = w.Write([]byte("<html>maintenance</html>"))
				return
			}
			_, _ = w.Write([]byte(`{"name":"remote_lib","isDiscontinued":true,"replacedBy":"new_lib","versions":[` +
				ver("remote_lib", "0.9.0", strings.Repeat("0", 64)) + `,` + ver("remote_lib", "1.0.0", sha256Hex(remoteArchive)) + `,` +
				ver("remote_lib", "2.0.0-dev.1", strings.Repeat("0", 64)) + `]}`))
		case "/api/packages/hello":
			// The upstream also has the locally hosted package: never offered through the virtual repository.
			_, _ = w.Write([]byte(`{"name":"hello","versions":[` + ver("hello", "9.0.0", strings.Repeat("0", 64)) + `]}`))
		case "/archives/remote_lib-1.0.0.tar.gz":
			archiveHits.Add(1)
			_, _ = w.Write(remoteArchive)
		case "/archives/remote_lib-0.9.0.tar.gz", "/archives/hello-9.0.0.tar.gz":
			// Another archive (gzip magic, so not taken for a rate-limit page): its checksum differs.
			_, _ = w.Write([]byte("\x1f\x8b\x08\x00 other bytes"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"pub-local","format":"pub","kind":"local"}`)
	createRepo(t, a, `{"name":"pub-remote","format":"pub","kind":"remote","remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	createRepo(t, a, `{"name":"pubs","format":"pub","kind":"virtual","virtual":{"members":["pub-local","pub-remote"],"defaultDeploy":"pub-local"}}`)

	// dart pub publish through the virtual repository.
	if r := mustDo(t, 401, "GET", b+"/pub/pubs/api/packages/versions/new", "", nil); !strings.HasPrefix(r.hdr.Get("WWW-Authenticate"), "Bearer") {
		t.Errorf("401 asks for %q", r.hdr.Get("WWW-Authenticate"))
	}
	var target struct {
		URL    string            `json:"url"`
		Fields map[string]string `json:"fields"`
	}
	mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/versions/new", "", admin).json(t, &target)
	if target.URL != b+"/pub/pubs/api/packages/versions/newUpload" {
		t.Errorf("upload URL = %q", target.URL)
	}
	archive := pubArchive(t, "name: hello\nversion: 1.0.0\ndescription: A test package.\nenvironment:\n  sdk: ^3.0.0\n")
	body, ctype := pubUpload(t, archive)
	hdr := map[string]string{"Content-Type": ctype}
	mustDo(t, 401, "POST", target.URL, body, map[string]string{"Content-Type": ctype})
	for k, v := range admin {
		hdr[k] = v
	}
	r := mustDo(t, 204, "POST", target.URL, body, hdr)
	finish := r.hdr.Get("Location")
	if !strings.HasPrefix(finish, b+"/pub/pubs/api/packages/versions/newUploadFinish?") {
		t.Fatalf("finish URL = %q", finish)
	}
	if r := mustDo(t, 200, "GET", finish, "", admin); !strings.Contains(string(r.body), `"success"`) {
		t.Errorf("finish = %s", r.body)
	}
	mustDo(t, 204, "POST", target.URL, body, hdr) // the same archive again
	other, octype := pubUpload(t, pubArchive(t, "name: hello\nversion: 1.0.0\ndescription: Changed.\n"))
	hdr["Content-Type"] = octype
	if r := mustDo(t, 409, "POST", target.URL, other, hdr); !strings.Contains(string(r.body), `"error":{"code":"conflict","message":`) {
		t.Errorf("conflict body = %s", r.body)
	}
	bad, bctype := pubUpload(t, []byte("not an archive"))
	hdr["Content-Type"] = bctype
	mustDo(t, 400, "POST", target.URL, bad, hdr)
	bad, bctype = pubUpload(t, pubArchive(t, "name: Hello\nversion: 1.0.0\n"))
	hdr["Content-Type"] = bctype
	mustDo(t, 400, "POST", target.URL, bad, hdr)
	mustDo(t, 405, "POST", a+"/pub/pub-remote/api/packages/versions/newUpload", body, hdr)

	var l pubListing
	r = mustDo(t, 200, "GET", b+"/pub/pub-local/api/packages/hello", "", admin)
	if r.hdr.Get("Content-Type") != "application/vnd.pub.v2+json" {
		t.Errorf("listing type = %q", r.hdr.Get("Content-Type"))
	}
	r.json(t, &l)
	if l.Name != "hello" || l.Latest.Version != "1.0.0" || len(l.Versions) != 1 ||
		l.Versions[0].ArchiveURL != b+"/pub/pub-local/packages/hello/versions/1.0.0.tar.gz" ||
		l.Versions[0].ArchiveSHA256 != sha256Hex(archive) || l.Versions[0].Pubspec["description"] != "A test package." {
		t.Errorf("local listing = %+v", l)
	}
	if r := mustDo(t, 200, "GET", b+"/pub/pubs/packages/hello/versions/1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, archive) {
		t.Error("archive differs")
	}
	mustDo(t, 404, "GET", b+"/pub/pubs/api/packages/missing", "", admin)
	mustDo(t, 404, "GET", b+"/pub/pubs/api/packages/_pub", "", admin)

	// The remote: listing cached, archives fetched once and checked.
	l = pubListing{}
	mustDo(t, 200, "GET", a+"/pub/pub-remote/api/packages/remote_lib", "", admin).json(t, &l)
	if l.Latest.Version != "1.0.0" || len(l.Versions) != 3 || l.Versions[1].ArchiveURL != a+"/pub/pub-remote/packages/remote_lib/versions/1.0.0.tar.gz" {
		t.Errorf("remote listing = %+v", l)
	}
	var raw map[string]any
	mustDo(t, 200, "GET", a+"/pub/pub-remote/api/packages/remote_lib", "", admin).json(t, &raw)
	if raw["isDiscontinued"] != true || raw["replacedBy"] != "new_lib" {
		t.Errorf("remote listing lost the discontinued flag: %v", raw)
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/pub/pubs/packages/remote_lib/versions/1.0.0.tar.gz", "", admin); !bytes.Equal(r.body, remoteArchive) {
			t.Error("remote archive differs")
		}
	}
	if archiveHits.Load() != 1 {
		t.Errorf("upstream archive fetched %d times", archiveHits.Load())
	}
	mustDo(t, 502, "GET", a+"/pub/pub-remote/packages/remote_lib/versions/0.9.0.tar.gz", "", admin) // the SHA-256 differs
	mustDo(t, 404, "GET", a+"/pub/pub-remote/packages/remote_lib/versions/3.0.0.tar.gz", "", admin)
	broken.Store(true)
	time.Sleep(1100 * time.Millisecond)
	l = pubListing{}
	mustDo(t, 200, "GET", a+"/pub/pub-remote/api/packages/remote_lib", "", admin).json(t, &l)
	if len(l.Versions) != 3 {
		t.Errorf("remote listing after a broken upstream document = %+v", l)
	}
	broken.Store(false)

	// The virtual repository hides the upstream's versions of the hosted package, also when nested.
	createRepo(t, a, `{"name":"pub-inner","format":"pub","kind":"virtual","virtual":{"members":["pub-remote"]}}`)
	createRepo(t, a, `{"name":"pub-outer","format":"pub","kind":"virtual","virtual":{"members":["pub-local","pub-inner"]}}`)
	for _, v := range []string{"pubs", "pub-outer"} {
		l = pubListing{}
		mustDo(t, 200, "GET", b+"/pub/"+v+"/api/packages/hello", "", admin).json(t, &l)
		if got := strings.Join(l.versions(), ","); got != "1.0.0" || l.Versions[0].ArchiveURL != b+"/pub/"+v+"/packages/hello/versions/1.0.0.tar.gz" {
			t.Errorf("%s listing of hello (the upstream's 9.0.0 must not appear) = %+v", v, l)
		}
		mustDo(t, 404, "GET", b+"/pub/"+v+"/packages/hello/versions/9.0.0.tar.gz", "", admin)
		mustDo(t, 200, "GET", b+"/pub/"+v+"/api/packages/remote_lib", "", admin)
	}
	mustDo(t, 200, "GET", b+"/pub/pub-inner/api/packages/hello", "", admin) // the upstream's own

	// Advisories: none, then one OSV record naming remote_lib in two affected blocks, listed once with the
	// versions of both.
	if r := mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/remote_lib/advisories", "", admin); strings.TrimSpace(string(r.body)) != `{"advisories":[]}` {
		t.Errorf("advisories = %s", r.body)
	}
	feed := osvZip(t, `{"id":"GHSA-pub0-0000-0001","aliases":["CVE-2026-0002"],"modified":"2026-11-01T00:00:00Z","summary":"Problem in remote_lib",`+
		`"affected":[{"package":{"ecosystem":"Pub","name":"remote_lib"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"0.9.5"}]}]},`+
		`{"package":{"ecosystem":"Pub","name":"remote_lib"},"versions":["1.0.0"]}]}`)
	mustDo(t, 200, "POST", a+"/api/v1/vulnerabilities/import?feed=Pub", string(feed), admin)
	var advs struct {
		Advisories []struct {
			ID       string `json:"id"`
			Affected []struct {
				Versions []string `json:"versions"`
			} `json:"affected"`
		} `json:"advisories"`
		AdvisoriesUpdated string `json:"advisoriesUpdated"`
	}
	// b answered the advisories before the import; the change reaches its cache through LISTEN/NOTIFY.
	waitWithin(t, 5*time.Second, func() bool {
		mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/remote_lib/advisories", "", admin).json(t, &advs)
		return len(advs.Advisories) > 0
	})
	if len(advs.Advisories) != 1 || advs.Advisories[0].ID != "GHSA-pub0-0000-0001" ||
		strings.Join(advs.Advisories[0].Affected[0].Versions, ",") != "0.9.0,1.0.0" || advs.AdvisoriesUpdated != "2026-11-01T00:00:00Z" {
		t.Errorf("advisories = %+v", advs)
	}
	l = pubListing{}
	mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/remote_lib", "", admin).json(t, &l)
	if l.AdvisoriesUpdated != "2026-11-01T00:00:00Z" {
		t.Errorf("listing advisoriesUpdated = %q", l.AdvisoriesUpdated)
	}
	mustDo(t, 404, "GET", b+"/pub/pubs/api/packages/missing/advisories", "", admin)

	// A path-limited reader sees only what it may read.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"pubdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": "Bearer " + newKey(t, a, "pubdev")}
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"pub-dev","repositories":["pubs","pub-local","pub-remote"],
		"paths":["remote_lib/**"],"grants":[{"user":"pubdev","actions":["read"]}]}`, admin)
	mustDo(t, 404, "GET", b+"/pub/pubs/api/packages/hello", "", dev)
	mustDo(t, 403, "GET", b+"/pub/pubs/packages/hello/versions/1.0.0.tar.gz", "", dev)
	mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/remote_lib", "", dev)
	mustDo(t, 403, "GET", b+"/pub/pubs/api/packages/versions/new", "", dev) // may not publish

	// Delete.
	mustDo(t, 401, "DELETE", a+"/pub/pubs/packages/hello/versions/1.0.0.tar.gz", "", nil)
	mustDo(t, 204, "DELETE", a+"/pub/pubs/packages/hello/versions/1.0.0.tar.gz", "", admin)
	mustDo(t, 404, "DELETE", a+"/pub/pubs/packages/hello/versions/1.0.0.tar.gz", "", admin)
	mustDo(t, 404, "GET", b+"/pub/pub-local/api/packages/hello", "", admin)
	l = pubListing{}
	mustDo(t, 200, "GET", b+"/pub/pubs/api/packages/hello", "", admin).json(t, &l) // the upstream's, no longer hidden
	if got := strings.Join(l.versions(), ","); got != "9.0.0" {
		t.Errorf("listing after the delete = %s", got)
	}
	mustDo(t, 405, "DELETE", a+"/pub/pub-remote/packages/remote_lib/versions/1.0.0.tar.gz", "", admin)
}
