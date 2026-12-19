// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/config"
)

// filesWorld is a node with the Artifactory-compatible API on, folder deletes bounded to 3 files, and dana, who may
// read, deploy and delete in some repositories (in parts, only under pub/ and mix/a*), and only read in ro-files.
type filesWorld struct {
	n       *node
	url     string
	dana    map[string]string
	danaRO  map[string]string
	upstrm  *httptest.Server
	fetched int
}

func newFilesWorld(t *testing.T, opts ...func(*config.Config)) *filesWorld {
	t.Helper()
	w := &filesWorld{}
	w.upstrm = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/dist/tool.bin" {
			http.NotFound(rw, r)
			return
		}
		w.fetched++
		_, _ = rw.Write([]byte("from upstream"))
	}))
	t.Cleanup(w.upstrm.Close)
	w.n = clusterWith(t, 1, func(c *config.Config) {
		artifactoryOn(map[string]string{"Files-Local": "files"})(c)
		c.Artifactory.FolderDelete.MaxFiles = 3
		for _, o := range opts {
			o(c)
		}
	})[0]
	u := w.n.url
	w.url = u
	createRepo(t, u, `{"name":"files","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"files-q","format":"generic","kind":"local","local":{"quota":{"hardBytes":10}}}`)
	createRepo(t, u, `{"name":"ro-files","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"secret","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"libs","format":"maven","kind":"local","local":{"versionPolicy":"releases"}}`)
	createRepo(t, u, `{"name":"libs-virt","format":"maven","kind":"virtual","virtual":{"members":["libs"],"defaultDeploy":"libs"}}`)
	createRepo(t, u, fmt.Sprintf(`{"name":"gremote","format":"generic","kind":"remote","remote":{"url":%q}}`, w.upstrm.URL+"/dist"))
	createRepo(t, u, `{"name":"parts","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"npmloc","format":"npm","kind":"local"}`)
	createRepo(t, u, `{"name":"npmremote","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`)
	createRepo(t, u, `{"name":"npmvirt","format":"npm","kind":"virtual","virtual":{"members":["npmloc","npmremote"]}}`)
	// gv deploys to secret, which dana may not read; pubfiles anyone may read.
	createRepo(t, u, `{"name":"gv","format":"generic","kind":"virtual","virtual":{"members":["files","secret"],"defaultDeploy":"secret"}}`)
	createRepo(t, u, `{"name":"pubfiles","format":"generic","kind":"local","anonymousRead":true}`)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"dana","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dana-rw","repositories":["files","files-q","libs",
		"libs-virt","gremote","npmloc","npmremote","npmvirt","gv"],"grants":[{"user":"dana","actions":["read","deploy","delete"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dana-ro","repositories":["ro-files"],
		"grants":[{"user":"dana","actions":["read"]}]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dana-part","repositories":["parts"],"paths":["pub/**","mix","mix/a*"],
		"grants":[{"user":"dana","actions":["read","deploy","delete"]}]}`, admin)
	sess := login(t, u, "dana", userPW)
	var key, ro struct{ Secret string }
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"ci"}`, cookieHdr(sess, true)).json(t, &key)
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"ro","readOnly":true}`, cookieHdr(sess, true)).json(t, &ro)
	w.dana, w.danaRO = bearerOf(key.Secret), bearerOf(ro.Secret)
	return w
}

// with returns hdr with the extra headers kv (name, value, ...).
func withHdr(hdr map[string]string, kv ...string) map[string]string {
	out := maps.Clone(hdr)
	if out == nil {
		out = map[string]string{}
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

// deployJSON is the deploy answer, decoded.
type deployJSON struct {
	Repo, Path, Created, CreatedBy, DownloadURI, MimeType, Size, URI string
	Checksums, OriginalChecksums                                     map[string]string
}

func TestArtifactoryDeployDownloadDelete(t *testing.T) {
	w := newFilesWorld(t)
	content := []byte("hello artifactory")
	url := w.url + "/artifactory/files/app/1.0/app.tar.gz"

	// The JFrog CLI's headers: X-Checksum holds the sha256.
	r := do(t, "PUT", url, bytes.NewReader(content), withHdr(w.dana, "X-Checksum", sum(content),
		"X-Checksum-Sha1", sha1Hex(content), "X-Checksum-Md5", md5Hex(content), "Content-Type", "application/gzip"))
	if r.code != 201 {
		t.Fatalf("deploy = %d %s", r.code, r.body)
	}
	// The contract: exactly the deploy JSON's fields, size as a string.
	var fields map[string]any
	if err := json.Unmarshal(r.body, &fields); err != nil {
		t.Fatal(err)
	}
	if got := slices.Sorted(maps.Keys(fields)); !slices.Equal(got, []string{"checksums", "created", "createdBy",
		"downloadUri", "mimeType", "originalChecksums", "path", "repo", "size", "uri"}) {
		t.Errorf("deploy JSON fields = %v", got)
	}
	var dj deployJSON
	if err := json.Unmarshal(r.body, &dj); err != nil {
		t.Fatal(err)
	}
	sums := map[string]string{"sha1": sha1Hex(content), "md5": md5Hex(content), "sha256": sum(content)}
	if dj.Repo != "files" || dj.Path != "/app/1.0/app.tar.gz" || dj.CreatedBy != "dana" || dj.MimeType != "application/gzip" ||
		dj.Size != fmt.Sprint(len(content)) || !maps.Equal(dj.Checksums, sums) || !maps.Equal(dj.OriginalChecksums, sums) ||
		dj.DownloadURI != "https://registry.example.org/artifactory/files/app/1.0/app.tar.gz" ||
		dj.URI != "https://registry.example.org/artifactory/api/storage/files/app/1.0/app.tar.gz" ||
		!strings.HasSuffix(dj.Created, "Z") || len(dj.Created) != len("2006-01-02T15:04:05.000Z") {
		t.Errorf("deploy JSON = %+v", dj)
	}
	// Download, with the three checksum headers; HEAD the same headers, no body; a range as natively.
	for _, method := range []string{"GET", "HEAD"} {
		g := do(t, method, url, nil, w.dana)
		if g.code != 200 || g.hdr.Get("X-Checksum-Sha256") != sum(content) || g.hdr.Get("X-Checksum-Sha1") != sha1Hex(content) ||
			g.hdr.Get("X-Checksum-Md5") != md5Hex(content) {
			t.Errorf("%s = %d %v", method, g.code, g.hdr)
		}
		if (method == "GET") != bytes.Equal(g.body, content) {
			t.Errorf("%s body = %q", method, g.body)
		}
	}
	if g := do(t, "GET", url, nil, withHdr(w.dana, "Range", "bytes=0-4")); g.code != 206 || string(g.body) != "hello" {
		t.Errorf("range = %d %q", g.code, g.body)
	}
	// The alias, and the native path, serve the same file.
	mustDo(t, 200, "GET", w.url+"/artifactory/Files-Local/app/1.0/app.tar.gz", "", w.dana)
	mustDo(t, 200, "GET", w.url+"/generic/files/app/1.0/app.tar.gz", "", w.dana)

	// The same content again is a retried deploy; other content where overwrites are not allowed is a conflict.
	mustDo(t, 201, "PUT", url, string(content), w.dana)
	if r := do(t, "PUT", url, strings.NewReader("other"), w.dana); r.code != 409 || jfrogError(t, r) == "" {
		t.Errorf("redeploy = %d %s", r.code, r.body)
	}

	// Supplied checksums are verified after ingest: a mismatch discards the upload with 400.
	for _, hdr := range [][]string{{"X-Checksum-Sha1", sha1Hex([]byte("x"))}, {"X-Checksum-Md5", md5Hex([]byte("x"))},
		{"X-Checksum-Sha256", sum([]byte("x"))}, {"X-Checksum", sum([]byte("x"))}, {"X-Checksum", sha1Hex([]byte("x"))},
		{"X-Checksum", md5Hex([]byte("x"))}} {
		r := do(t, "PUT", w.url+"/artifactory/files/bad.bin", strings.NewReader("content"), withHdr(w.dana, hdr...))
		if r.code != 400 || !strings.Contains(jfrogError(t, r), "does not match") {
			t.Errorf("%s mismatch = %d %s", hdr[0], r.code, r.body)
		}
	}
	// Malformed ones are refused before the content is read.
	for _, hdr := range [][]string{{"X-Checksum-Sha1", "xyz"}, {"X-Checksum", "abc"},
		{"X-Checksum", sum(content), "X-Checksum-Sha256", sum([]byte("x"))}} {
		r := do(t, "PUT", w.url+"/artifactory/files/bad.bin", strings.NewReader("content"), withHdr(w.dana, hdr...))
		if r.code != 400 || jfrogError(t, r) == "" {
			t.Errorf("%v = %d %s", hdr, r.code, r.body)
		}
	}
	mustDo(t, 404, "GET", w.url+"/generic/files/bad.bin", "", admin)
	if r := do(t, "PUT", w.url+"/artifactory/files/a.zip", strings.NewReader("zip"), withHdr(w.dana, "X-Explode-Archive", "true")); r.code != 400 ||
		!strings.Contains(jfrogError(t, r), "X-Explode-Archive") {
		t.Errorf("explode = %d %s", r.code, r.body)
	}

	// Paths: a literal ';' is %3B; an encoded '/' is refused; a folder takes no PUT.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/semi%3Bcolon%20x.txt", "s", w.dana)
	mustDo(t, 200, "GET", w.url+"/generic/files/semi;colon%20x.txt", "", w.dana)
	for _, p := range []string{"/artifactory/files/a%2Fb.txt", "/artifactory/files/a%2fb.txt", "/artifactory/files%2Fx/b.txt",
		"/artifactory/files/dir/"} {
		if r := do(t, "PUT", w.url+p, strings.NewReader("x"), w.dana); r.code != 400 || jfrogError(t, r) == "" {
			t.Errorf("PUT %s = %d %s", p, r.code, r.body)
		}
	}

	// Checksum deploy: no body, the blob of a file dana can read.
	r = do(t, "PUT", w.url+"/artifactory/files/copy/app.tar.gz", nil, withHdr(w.dana, "X-Checksum-Deploy", "true",
		"X-Checksum-Sha256", sum(content), "X-Checksum-Sha1", sha1Hex(content)))
	if r.code != 201 {
		t.Fatalf("checksum deploy = %d %s", r.code, r.body)
	}
	if g := mustDo(t, 200, "GET", w.url+"/artifactory/files/copy/app.tar.gz", "", w.dana); !bytes.Equal(g.body, content) {
		t.Errorf("checksum-deployed content = %q", g.body)
	}
	// A 64-character X-Checksum is a sha256 too.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/copy/two.tar.gz", "", withHdr(w.dana, "X-Checksum-Deploy", "true",
		"X-Checksum", sum(content)))
	// sha1 or md5 only: always 404, saying why.
	for _, hdr := range [][]string{{"X-Checksum-Sha1", sha1Hex(content), "X-Checksum-Md5", md5Hex(content)},
		{"X-Checksum", sha1Hex(content)}, {"X-Checksum-Md5", md5Hex(content)}} {
		r = do(t, "PUT", w.url+"/artifactory/files/copy/three.tar.gz", nil, withHdr(w.dana,
			append([]string{"X-Checksum-Deploy", "true"}, hdr...)...))
		if r.code != 404 || !strings.Contains(jfrogError(t, r), "no file is deployed by its SHA-1 or MD5") {
			t.Errorf("checksum deploy by %v = %d %s", hdr, r.code, r.body)
		}
	}
	// A blob that backs only a file dana cannot read answers as one that is not stored at all.
	secretContent := []byte("top secret content")
	mustDo(t, 201, "PUT", w.url+"/generic/secret/s.bin", string(secretContent), admin)
	unknown := do(t, "PUT", w.url+"/artifactory/files/copy/u.bin", nil, withHdr(w.dana, "X-Checksum-Deploy", "true",
		"X-Checksum-Sha256", sum([]byte("never stored"))))
	hiddenBlob := do(t, "PUT", w.url+"/artifactory/files/copy/u.bin", nil, withHdr(w.dana, "X-Checksum-Deploy", "true",
		"X-Checksum-Sha256", sum(secretContent)))
	if unknown.code != 404 || hiddenBlob.code != 404 || string(unknown.body) != string(hiddenBlob.body) || jfrogError(t, unknown) == "" {
		t.Errorf("unknown blob = %d %s; unreadable blob = %d %s", unknown.code, unknown.body, hiddenBlob.code, hiddenBlob.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/files/copy/u.bin", "", admin)

	// The quota applies as natively.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files-q/a.bin", "12345678", w.dana)
	if r := do(t, "PUT", w.url+"/artifactory/files-q/b.bin", strings.NewReader("12345678"), w.dana); r.code != 413 ||
		!strings.Contains(jfrogError(t, r), "quota") {
		t.Errorf("over the quota = %d %s", r.code, r.body)
	}
	// A checksum deploy is an upload like any other: the quota applies to it too.
	if r := do(t, "PUT", w.url+"/artifactory/files-q/c.bin", nil, withHdr(w.dana, "X-Checksum-Deploy", "true",
		"X-Checksum-Sha256", sum(content))); r.code != 413 {
		t.Errorf("checksum deploy over the quota = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/files-q/b.bin", "", admin)

	// Writes are audited as natively, marked as made through this API.
	var audit struct {
		Entries []struct {
			Target  string
			Details map[string]any
		}
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=artifact.upload", "", admin).json(t, &audit)
	marked := map[string]bool{}
	for _, e := range audit.Entries {
		marked[e.Target] = e.Details["api"] == "artifactory"
	}
	if !marked["files/app/1.0/app.tar.gz"] || !marked["files/copy/app.tar.gz"] || marked["secret/s.bin"] {
		t.Errorf("audit marks = %v", marked)
	}

	// DELETE of a file, through the handler.
	mustDo(t, 204, "DELETE", w.url+"/artifactory/files/copy/two.tar.gz", "", w.dana)
	mustDo(t, 404, "GET", w.url+"/generic/files/copy/two.tar.gz", "", admin)
	if r := do(t, "DELETE", w.url+"/artifactory/files/copy/two.tar.gz", nil, w.dana); r.code != 404 || jfrogError(t, r) == "" {
		t.Errorf("deleting it again = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=artifact.delete", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Details["api"] != "artifactory" {
		t.Errorf("delete audit = %+v", audit.Entries)
	}
	// A whole repository is not deleted here.
	if r := do(t, "DELETE", w.url+"/artifactory/files/", nil, w.dana); r.code != 400 || jfrogError(t, r) == "" {
		t.Errorf("DELETE of the root = %d %s", r.code, r.body)
	}
}

func TestArtifactoryFolderDelete(t *testing.T) {
	w := newFilesWorld(t)
	for _, p := range []string{"rel/a.txt", "rel/b/c.txt", "rel/b/d.txt", "relative.txt", "big/1", "big/2", "big/3", "big/4"} {
		mustDo(t, 201, "PUT", w.url+"/artifactory/files/"+p, p, w.dana)
	}
	// More files than folderDelete.maxFiles: nothing is deleted.
	if r := do(t, "DELETE", w.url+"/artifactory/files/big", nil, w.dana); r.code != 409 || !strings.Contains(jfrogError(t, r), "more than 3 files") {
		t.Errorf("DELETE big = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/generic/files/big/1", "", w.dana)
	// A folder: every file under it, and nothing beside it with the same prefix.
	mustDo(t, 204, "DELETE", w.url+"/artifactory/files/rel/", "", w.dana)
	for _, p := range []string{"rel/a.txt", "rel/b/c.txt", "rel/b/d.txt"} {
		mustDo(t, 404, "GET", w.url+"/generic/files/"+p, "", w.dana)
	}
	mustDo(t, 200, "GET", w.url+"/generic/files/relative.txt", "", w.dana)
	if r := do(t, "DELETE", w.url+"/artifactory/files/rel", nil, w.dana); r.code != 404 || jfrogError(t, r) == "" {
		t.Errorf("DELETE of an empty folder = %d %s", r.code, r.body)
	}
	// Each file needs delete, checked for all of them before any is deleted.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/held/x", "x", w.dana)
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/held/y", "y", w.dana)
	if r := do(t, "DELETE", w.url+"/artifactory/files/held", nil, w.danaRO); r.code != 403 || jfrogError(t, r) == "" {
		t.Errorf("read-only key, folder = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/generic/files/held/x", "", w.dana)
	mustDo(t, 200, "GET", w.url+"/generic/files/held/y", "", w.dana)

	// The bound counts every file under the folder, also those the caller may not read: dana may read two of the
	// six files under parts/mix, and the folder is refused whole all the same.
	for _, p := range []string{"mix/a1", "mix/a2", "mix/b1", "mix/b2", "mix/b3", "mix/b4"} {
		mustDo(t, 201, "PUT", w.url+"/generic/parts/"+p, p, admin)
	}
	if r := do(t, "DELETE", w.url+"/artifactory/parts/mix", nil, w.dana); r.code != 409 || !strings.Contains(jfrogError(t, r), "more than 3 files") {
		t.Errorf("DELETE of a folder holding mostly files dana may not read = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/generic/parts/mix/a1", "", admin)
	// Within the bound, the files dana may read go, and the others stay.
	for _, p := range []string{"mix/b2", "mix/b3", "mix/b4"} {
		mustDo(t, 204, "DELETE", w.url+"/generic/parts/"+p, "", admin)
	}
	mustDo(t, 204, "DELETE", w.url+"/artifactory/parts/mix", "", w.dana)
	mustDo(t, 404, "GET", w.url+"/generic/parts/mix/a1", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/parts/mix/a2", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/parts/mix/b1", "", admin)
}

// TestArtifactoryVirtualDeployHiddenTarget: a deploy to a virtual repository whose default deploy repository the
// caller may not read is refused naming only the virtual repository (401 to an anonymous caller), and writes nothing.
func TestArtifactoryVirtualDeployHiddenTarget(t *testing.T) {
	w := newFilesWorld(t)
	for name, c := range map[string]struct {
		hdr  map[string]string
		code int
		msg  string
	}{
		"dana":                 {w.dana, 403, "permission denied: deploy on gv"},
		"dana's read-only key": {w.danaRO, 403, "permission denied: deploy on gv"},
		"anonymous":            {nil, 401, "authentication required"},
	} {
		for _, hdr := range []map[string]string{c.hdr, withHdr(c.hdr, "X-Checksum-Deploy", "true", "X-Checksum-Sha256",
			sum([]byte("new")))} {
			r := do(t, "PUT", w.url+"/artifactory/gv/new.bin", strings.NewReader("new"), hdr)
			if r.code != c.code || jfrogError(t, r) != c.msg || strings.Contains(string(r.body), "secret") ||
				strings.Contains(fmt.Sprint(r.hdr), "secret") {
				t.Errorf("%s: deploy through gv = %d %s %v, want %d %q", name, r.code, r.body, r.hdr, c.code, c.msg)
			}
		}
	}
	// Anyone may read pubv, but not its default deploy repository: an anonymous caller is asked for credentials,
	// as for any deploy it may not make, and the target is not named.
	createRepo(t, w.url, `{"name":"pubv","format":"generic","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["pubfiles","secret"],"defaultDeploy":"secret"}}`)
	mustDo(t, 401, "GET", w.url+"/artifactory/gv/x", "", nil) // gv itself is hidden from anonymous callers
	mustDo(t, 404, "GET", w.url+"/artifactory/pubv/x", "", nil)
	r := do(t, "PUT", w.url+"/artifactory/pubv/new.bin", strings.NewReader("new"), nil)
	if r.code != 401 || jfrogError(t, r) != "authentication required" || r.hdr.Get("WWW-Authenticate") == "" ||
		strings.Contains(string(r.body), "secret") {
		t.Errorf("anonymous deploy through pubv = %d %s %v", r.code, r.body, r.hdr)
	}
	if r := do(t, "PUT", w.url+"/artifactory/pubv/new.bin", strings.NewReader("new"), w.dana); r.code != 403 ||
		jfrogError(t, r) != "permission denied: deploy on pubv" {
		t.Errorf("dana's deploy through pubv = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/secret/new.bin", "", admin)
	// A caller who may read the target is told where the file went.
	r = do(t, "PUT", w.url+"/artifactory/gv/new.bin", strings.NewReader("new"), admin)
	var dj deployJSON
	if err := json.Unmarshal(r.body, &dj); r.code != 201 || err != nil || dj.Repo != "secret" ||
		!strings.HasSuffix(dj.DownloadURI, "/artifactory/secret/new.bin") || !strings.HasSuffix(dj.URI, "/artifactory/api/storage/secret/new.bin") {
		t.Errorf("admin's deploy through gv = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", w.url+"/generic/secret/new.bin", "", admin)
}

// TestArtifactorySecurityHeaders: every answer under /artifactory says not to sniff its type and runs nothing a
// browser could take for a page; a stored file of a type a browser would render is served as an attachment.
func TestArtifactorySecurityHeaders(t *testing.T) {
	w := newFilesWorld(t)
	page := "<html><script>alert(1)</script></html>"
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/page.html", page, withHdr(admin, "Content-Type", "text/html"))
	for _, c := range []struct {
		method, path string
		hdr          map[string]string
		code         int
	}{
		{"GET", "/artifactory/api/system/ping", nil, 200},
		{"GET", "/artifactory/api/nope", w.dana, 404},
		{"POST", "/artifactory/api/system/ping", w.dana, 405},
		{"GET", "/artifactory/no-such-repo/x", w.dana, 404},
		{"GET", "/artifactory/pubfiles/page.html", nil, 200},
		{"HEAD", "/artifactory/pubfiles/page.html", nil, 200},
		{"PUT", "/artifactory/files/page.html", w.dana, 201},
		{"GET", "/artifactory/files/page.html", w.dana, 200},
		{"PUT", "/artifactory/ro-files/x", w.dana, 403},
		{"GET", "/artifactory/api/repositories", w.dana, 200},
	} {
		var body io.Reader
		hdr := c.hdr
		if c.method == "PUT" {
			body, hdr = strings.NewReader(page), withHdr(hdr, "Content-Type", "text/html")
		}
		r := do(t, c.method, w.url+c.path, body, hdr)
		if r.code != c.code || r.hdr.Get("X-Content-Type-Options") != "nosniff" ||
			r.hdr.Get("Content-Security-Policy") != "sandbox; default-src 'none'" {
			t.Errorf("%s %s = %d, headers %v", c.method, c.path, r.code, r.hdr)
		}
		if strings.HasSuffix(c.path, "page.html") && c.method != "PUT" &&
			(strings.Contains(r.hdr.Get("Content-Type"), "html") || !strings.HasPrefix(r.hdr.Get("Content-Disposition"), "attachment")) {
			t.Errorf("%s %s: a page served as %q, %q", c.method, c.path, r.hdr.Get("Content-Type"), r.hdr.Get("Content-Disposition"))
		}
	}
}

func TestArtifactoryMatrixProperties(t *testing.T) {
	w := newFilesWorld(t)
	props := func(path string) map[string]string {
		t.Helper()
		var a struct{ Properties map[string]string }
		mustDo(t, 200, "GET", w.url+"/api/v1/repositories/files/artifact?path="+path, "", admin).json(t, &a)
		return a.Properties
	}
	// The JFrog CLI's encoding (url.QueryEscape, '+' is a space), with its trailing ';'.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/p/a.txt;build.name=my+build;vcs.url=https%3A%2F%2Fgit.example.org%2Frepo;empty=;", "a", w.dana)
	if got, want := props("p/a.txt"), map[string]string{"build.name": "my build", "vcs.url": "https://git.example.org/repo", "empty": ""}; !maps.Equal(got, want) {
		t.Errorf("properties = %v, want %v", got, want)
	}
	// Deploying again sets the properties sent, even when the content is the same.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/p/a.txt;qa=passed", "a", w.dana)
	if got := props("p/a.txt"); !maps.Equal(got, map[string]string{"qa": "passed"}) {
		t.Errorf("after the same file again = %v", got)
	}
	// A deploy without parameters leaves them alone.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/p/a.txt", "a", w.dana)
	if got := props("p/a.txt"); !maps.Equal(got, map[string]string{"qa": "passed"}) {
		t.Errorf("after a deploy without parameters = %v", got)
	}
	// A key twice keeps its last value, as jf rt upload --build-name repeats vcs.url in GitHub Actions.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/p/twice.txt;vcs.url=https%3A%2F%2Fg.example.org%2Fr;vcs.url=https%3A%2F%2Fg.example.org%2Fr.git", "t", w.dana)
	if got := props("p/twice.txt"); !maps.Equal(got, map[string]string{"vcs.url": "https://g.example.org/r.git"}) {
		t.Errorf("a key twice = %v", got)
	}
	// Refused before anything is stored: several values, an invalid key, too many, parameters not at the end, and
	// parameters on other methods.
	many := ""
	for i := range 65 {
		many += fmt.Sprintf(";k%d=v", i)
	}
	for _, c := range []struct{ method, path, want string }{
		{"PUT", "p/m.txt;tags=a,b", "multi-valued"},
		{"PUT", "p/m.txt;bad%20key=x", "invalid property"},
		{"PUT", "p/m.txt" + many, "at most 64"},
		{"PUT", "p;x=1/m.txt", "must come at the end"},
		{"GET", "p/a.txt;qa=failed", "deploy (PUT) only"},
		{"DELETE", "p/a.txt;qa=failed", "deploy (PUT) only"},
	} {
		r := do(t, c.method, w.url+"/artifactory/files/"+c.path, strings.NewReader("m"), w.dana)
		if r.code != 400 || !strings.Contains(jfrogError(t, r), c.want) {
			t.Errorf("%s %s = %d %s", c.method, c.path, r.code, r.body)
		}
	}
	mustDo(t, 404, "GET", w.url+"/generic/files/p/m.txt", "", admin)
	// A literal comma is %2C.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/p/c.txt;list=a%2Cb", "c", w.dana)
	if got := props("p/c.txt"); got["list"] != "a,b" {
		t.Errorf("literal comma = %v", got)
	}
	// Properties commit with the file: a deploy that fails stores neither.
	r := do(t, "PUT", w.url+"/artifactory/files/p/c.txt;list=x", strings.NewReader("different"), w.dana)
	if r.code != 409 {
		t.Fatalf("redeploy = %d %s", r.code, r.body)
	}
	if got := props("p/c.txt"); got["list"] != "a,b" {
		t.Errorf("after a refused deploy = %v", got)
	}
}

func TestArtifactoryMavenAndFormats(t *testing.T) {
	w := newFilesWorld(t)
	jar := []byte("jar content")
	// Maven deploys through its handler: the version policy applies, and a virtual deploys to its default target.
	r := do(t, "PUT", w.url+"/artifactory/libs-virt/com/example/lib/1.0/lib-1.0.jar", bytes.NewReader(jar),
		withHdr(w.dana, "X-Checksum-Sha1", sha1Hex(jar)))
	if r.code != 201 {
		t.Fatalf("maven deploy = %d %s", r.code, r.body)
	}
	var dj deployJSON
	if err := json.Unmarshal(r.body, &dj); err != nil || dj.Repo != "libs" || dj.Path != "/com/example/lib/1.0/lib-1.0.jar" ||
		dj.MimeType != "application/java-archive" || dj.Checksums["sha1"] != sha1Hex(jar) {
		t.Errorf("maven deploy JSON = %s", r.body)
	}
	if r := do(t, "PUT", w.url+"/artifactory/libs/com/example/lib/2.0-SNAPSHOT/lib-2.0-SNAPSHOT.jar", strings.NewReader("s"), w.dana); r.code != 400 ||
		!strings.Contains(jfrogError(t, r), "release versions only") {
		t.Errorf("snapshot to a releases repository = %d %s", r.code, r.body)
	}
	// A checksum file the client uploads after the jar: accepted, and answered with the deploy JSON's location.
	r = do(t, "PUT", w.url+"/artifactory/libs/com/example/lib/1.0/lib-1.0.jar.sha1", strings.NewReader(sha1Hex(jar)), w.dana)
	if r.code != 201 || !strings.Contains(string(r.body), `"downloadUri"`) {
		t.Errorf("checksum file = %d %s", r.code, r.body)
	}
	g := mustDo(t, 200, "GET", w.url+"/artifactory/libs-virt/com/example/lib/1.0/lib-1.0.jar", "", w.dana)
	if !bytes.Equal(g.body, jar) || g.hdr.Get("X-Checksum-Sha1") != sha1Hex(jar) {
		t.Errorf("maven download = %q %v", g.body, g.hdr)
	}
	mustDo(t, 200, "GET", w.url+"/artifactory/libs/com/example/lib/maven-metadata.xml", "", w.dana)
	mustDo(t, 204, "DELETE", w.url+"/artifactory/libs/com/example/lib/1.0/lib-1.0.jar", "", w.dana)
	// Deletes go to local repositories, as natively.
	if r := do(t, "DELETE", w.url+"/artifactory/libs-virt/com/example/x.jar", nil, w.dana); r.code != 405 || jfrogError(t, r) == "" {
		t.Errorf("DELETE through a virtual = %d %s", r.code, r.body)
	}

	// A generic remote fetches from its upstream once; <remote>-cache serves only what is cached.
	if r := do(t, "GET", w.url+"/artifactory/gremote-cache/tool.bin", nil, w.dana); r.code != 404 || !strings.Contains(jfrogError(t, r), "not cached") {
		t.Errorf("cache before the fetch = %d %s", r.code, r.body)
	}
	if g := mustDo(t, 200, "GET", w.url+"/artifactory/gremote/tool.bin", "", w.dana); string(g.body) != "from upstream" {
		t.Errorf("remote = %q", g.body)
	}
	if g := mustDo(t, 200, "GET", w.url+"/artifactory/gremote-cache/tool.bin", "", w.dana); string(g.body) != "from upstream" || w.fetched != 1 {
		t.Errorf("cache = %q, fetched %d times", g.body, w.fetched)
	}
	for _, method := range []string{"PUT", "DELETE"} {
		if r := do(t, method, w.url+"/artifactory/gremote-cache/tool.bin", strings.NewReader("x"), w.dana); r.code != 405 || jfrogError(t, r) == "" {
			t.Errorf("%s in a cache = %d %s", method, r.code, r.body)
		}
	}

	// Other formats: stored files only, never fetched; no deploys or deletes.
	ctx := context.Background()
	npm, err := w.n.app.Repos.Get(ctx, "npmloc")
	if err != nil {
		t.Fatal(err)
	}
	tgz := []byte("npm tarball")
	u, err := w.n.app.Blobs.Ingest(ctx, bytes.NewReader(tgz), blob.Expect{Size: int64(len(tgz))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.n.app.Artifacts.Put(ctx, npm.ID, "pkg/-/pkg-1.0.0.tgz", u, artifact.PutOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, key := range []string{"npmloc", "npmvirt"} {
		g := mustDo(t, 200, "GET", w.url+"/artifactory/"+key+"/pkg/-/pkg-1.0.0.tgz", "", w.dana)
		if !bytes.Equal(g.body, tgz) || g.hdr.Get("X-Checksum-Md5") != md5Hex(tgz) {
			t.Errorf("%s = %q %v", key, g.body, g.hdr)
		}
	}
	for _, key := range []string{"npmremote", "npmremote-cache", "npmvirt"} {
		r := do(t, "GET", w.url+"/artifactory/"+key+"/other/-/other-1.0.0.tgz", nil, w.dana)
		if r.code != 404 || !strings.Contains(jfrogError(t, r), "not cached; fetch it through /npm/") {
			t.Errorf("%s, not cached = %d %s", key, r.code, r.body)
		}
	}
	for _, method := range []string{"PUT", "DELETE"} {
		r := do(t, method, w.url+"/artifactory/npmloc/pkg/-/pkg-1.0.0.tgz", strings.NewReader("x"), w.dana)
		if r.code != 405 || !strings.Contains(jfrogError(t, r), "format's client") {
			t.Errorf("%s npm = %d %s", method, r.code, r.body)
		}
	}
	// A folder has no content.
	if r := do(t, "GET", w.url+"/artifactory/npmloc/pkg/", nil, w.dana); r.code != 404 || jfrogError(t, r) == "" {
		t.Errorf("GET of a folder = %d %s", r.code, r.body)
	}
	// Other methods.
	if r := do(t, "POST", w.url+"/artifactory/files/x", nil, w.dana); r.code != 405 || r.hdr.Get("Allow") == "" {
		t.Errorf("POST = %d %v", r.code, r.hdr)
	}
}

// TestArtifactoryFilesHiddenEqualsMissing extends the leak matrix to files: a file request to a repository, or a
// path, the caller may not read answers byte for byte like one to a repository that does not exist, whatever the
// method; 403 comes only for a caller who can read the target but lacks the action.
func TestArtifactoryFilesHiddenEqualsMissing(t *testing.T) {
	w := newFilesWorld(t)
	mustDo(t, 201, "PUT", w.url+"/generic/secret/s.bin", "secret", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/ro-files/r.bin", "readable", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/ro-files/dir/r.bin", "readable", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/files/keep.bin", "keep", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/priv/x.bin", "private", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/pub/x.bin", "public", admin)
	callers := map[string]map[string]string{"anonymous": nil, "dana": w.dana, "dana's read-only key": w.danaRO}
	// Hidden: a repository dana may not read, and paths of parts outside the paths dana may read.
	hidden := []string{"secret/s.bin", "secret/missing.bin", "secret/dir/", "secret", "parts/priv/x.bin", "parts/priv/",
		"parts/priv", "parts/other.bin"}
	missing := []string{"no-such-repo/s.bin", "No-Such-Local/s.bin", "ghost-cache/s.bin", "UPPER/x", strings.Repeat("x", 3000) + "/a"}
	for _, method := range []string{"GET", "HEAD", "PUT", "DELETE"} {
		for name, hdr := range callers {
			ref := do(t, method, w.url+"/artifactory/no-such-repo/a/b.txt", strings.NewReader("body"), hdr)
			want := http.StatusNotFound
			if hdr == nil {
				want = http.StatusUnauthorized
			}
			if ref.code != want || (method != "HEAD" && jfrogError(t, ref) == "") {
				t.Fatalf("%s %s: missing = %d %s", method, name, ref.code, ref.body)
			}
			for _, p := range append(hidden, missing...) {
				got := do(t, method, w.url+"/artifactory/"+p, strings.NewReader("body"), hdr)
				if got.code != ref.code || string(got.body) != string(ref.body) || !sameHeaders(got.hdr, ref.hdr) {
					t.Errorf("%s %s, %.40s: %d %s %v; a missing repository: %d %s %v", method, name, p, got.code, got.body,
						got.hdr, ref.code, ref.body, ref.hdr)
				}
			}
		}
	}
	// Nothing was written or deleted.
	mustDo(t, 200, "GET", w.url+"/generic/secret/s.bin", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/secret/a/b.txt", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/secret/missing.bin", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/parts/priv/x.bin", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/parts/other.bin", "", admin)
	// The paths dana may read answer: the file, and a folder delete of them.
	mustDo(t, 200, "GET", w.url+"/artifactory/parts/pub/x.bin", "", w.dana)
	mustDo(t, 201, "PUT", w.url+"/artifactory/parts/pub/y.bin", "y", w.dana)
	mustDo(t, 204, "DELETE", w.url+"/artifactory/parts/pub/", "", w.dana)
	mustDo(t, 404, "GET", w.url+"/generic/parts/pub/x.bin", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/parts/priv/x.bin", "", admin)

	// Readable but not writable: 403, in Artifactory's shape (401, asking for credentials, to an anonymous caller of
	// a public repository).
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/p.bin", "public", admin)
	for _, c := range []struct {
		method, path string
		hdr          map[string]string
		code         int
	}{
		{"PUT", "ro-files/new.bin", w.dana, 403},
		{"DELETE", "ro-files/r.bin", w.dana, 403},
		{"DELETE", "ro-files/dir/", w.dana, 403},
		{"PUT", "files/new.bin", w.danaRO, 403},
		{"DELETE", "files/keep.bin", w.danaRO, 403},
		{"PUT", "pubfiles/new.bin", nil, 401},
		{"DELETE", "pubfiles/p.bin", nil, 401},
	} {
		r := do(t, c.method, w.url+"/artifactory/"+c.path, strings.NewReader("x"), c.hdr)
		if r.code != c.code || jfrogError(t, r) == "" || (c.code == 401) != (r.hdr.Get("WWW-Authenticate") != "") {
			t.Errorf("%s %s = %d %s %v, want %d", c.method, c.path, r.code, r.body, r.hdr, c.code)
		}
	}
	mustDo(t, 200, "GET", w.url+"/artifactory/pubfiles/p.bin", "", nil)
	mustDo(t, 404, "GET", w.url+"/generic/pubfiles/new.bin", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/ro-files/r.bin", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/ro-files/new.bin", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/ro-files/dir/r.bin", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/files/keep.bin", "", admin)
}
