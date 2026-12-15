// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/config"
)

// storageURL is the api/storage URL of key/path on the files world's node.
func (w *filesWorld) storage(path string) string { return w.url + "/artifactory/api/storage/" + path }

// putRaw stores content at path in the named repository directly, as a format (or a remote's fetch) would.
func (w *filesWorld) putRaw(t *testing.T, repoName, path, content string) {
	t.Helper()
	ctx := context.Background()
	rp, err := w.n.app.Repos.Get(ctx, repoName)
	if err != nil {
		t.Fatal(err)
	}
	u, err := w.n.app.Blobs.Ingest(ctx, strings.NewReader(content), blob.Expect{Size: int64(len(content))})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := w.n.app.Artifacts.Put(ctx, rp.ID, path, u, artifact.PutOptions{Overwrite: true}); err != nil {
		t.Fatal(err)
	}
}

type fileInfoJSON struct {
	URI, DownloadURI, Repo, Path, Created, CreatedBy, LastModified, ModifiedBy, LastUpdated, Size, MimeType string
	Checksums, OriginalChecksums                                                                            map[string]string
}

type folderInfoJSON struct {
	URI, Repo, Path, Created, LastModified, LastUpdated string
	Children                                            []struct {
		URI    string
		Folder bool
	}
}

type fileListJSON struct {
	URI, Created string
	Files        []struct {
		URI, LastModified, SHA1, SHA2 string
		Size                          int64
		Folder                        bool
		MdTimestamps                  map[string]string
	}
}

func (l fileListJSON) uris() string {
	var out []string
	for _, f := range l.Files {
		out = append(out, f.URI)
	}
	return strings.Join(out, " ")
}

func (f folderInfoJSON) children() string {
	var out []string
	for _, c := range f.Children {
		s := c.URI
		if c.Folder {
			s += "(d)"
		}
		out = append(out, s)
	}
	return strings.Join(out, " ")
}

func parseStamp(t *testing.T, s string) time.Time {
	t.Helper()
	tm, err := time.Parse("2006-01-02T15:04:05.000Z07:00", s)
	if err != nil {
		t.Fatalf("time %q: %v", s, err)
	}
	return tm
}

// TestArtifactoryStorageInfo: file info and folder info in Artifactory's shapes, under the key the client used;
// a folder exists only as the prefix of files, its times are its oldest and newest file's.
func TestArtifactoryStorageInfo(t *testing.T) {
	w := newFilesWorld(t)
	for _, p := range []string{"a/one.txt", "a/b/two.txt", "top.txt"} {
		mustDo(t, 201, "PUT", w.url+"/generic/files/"+p, "content of "+p, admin)
	}
	r := mustDo(t, 200, "GET", w.storage("Files-Local/a/one.txt"), "", w.dana)
	var fi fileInfoJSON
	r.json(t, &fi)
	content := []byte("content of a/one.txt")
	sums := map[string]string{"sha1": sha1Hex(content), "md5": md5Hex(content), "sha256": sha256Hex(content)}
	if fi.URI != "https://registry.example.org/artifactory/api/storage/Files-Local/a/one.txt" ||
		fi.DownloadURI != "https://registry.example.org/artifactory/Files-Local/a/one.txt" || fi.Repo != "Files-Local" ||
		fi.Path != "/a/one.txt" || fi.Size != fmt.Sprint(len(content)) || fi.CreatedBy != "bootstrap" ||
		fi.ModifiedBy != "bootstrap" || fi.MimeType == "" || fmt.Sprint(fi.Checksums) != fmt.Sprint(sums) ||
		fmt.Sprint(fi.OriginalChecksums) != fmt.Sprint(sums) || fi.LastUpdated != fi.LastModified {
		t.Errorf("file info = %s", r.body)
	}
	if parseStamp(t, fi.LastModified).Before(parseStamp(t, fi.Created)) {
		t.Errorf("file info times = %s", r.body)
	}
	if ct := r.hdr.Get("Content-Type"); ct != "application/vnd.org.jfrog.artifactory.storage.FileInfo+json" ||
		r.hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("file info headers = %v", r.hdr)
	}
	var keys map[string]json.RawMessage
	r.json(t, &keys)
	var names []string
	for k := range keys {
		names = append(names, k)
	}
	slices.Sort(names)
	if got := strings.Join(names, " "); got != "checksums created createdBy downloadUri lastModified lastUpdated "+
		"mimeType modifiedBy originalChecksums path repo size uri" {
		t.Errorf("file info fields = %s", got)
	}

	// Folders: the prefix of files; the trailing '/' is optional.
	for _, p := range []string{"files/a", "files/a/"} {
		r := mustDo(t, 200, "GET", w.storage(p), "", w.dana)
		var fo folderInfoJSON
		r.json(t, &fo)
		if fo.URI != "https://registry.example.org/artifactory/api/storage/files/a" || fo.Repo != "files" ||
			fo.Path != "/a" || fo.children() != "/b(d) /one.txt" || fo.LastUpdated != fo.LastModified ||
			r.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.storage.FolderInfo+json" {
			t.Errorf("%s = %s %v", p, r.body, r.hdr)
		}
		one, _ := w.n.app.Artifacts.Get(context.Background(), repoID(t, w, "files"), "a/one.txt")
		two, _ := w.n.app.Artifacts.Get(context.Background(), repoID(t, w, "files"), "a/b/two.txt")
		if !parseStamp(t, fo.Created).Equal(one.CreatedAt.Truncate(time.Millisecond)) ||
			!parseStamp(t, fo.LastModified).Equal(two.UpdatedAt.Truncate(time.Millisecond)) {
			t.Errorf("%s times = %s; oldest %v, newest %v", p, r.body, one.CreatedAt, two.UpdatedAt)
		}
	}
	for _, p := range []string{"files", "files/"} {
		var fo folderInfoJSON
		mustDo(t, 200, "GET", w.storage(p), "", w.dana).json(t, &fo)
		if fo.Path != "/" || fo.URI != "https://registry.example.org/artifactory/api/storage/files" ||
			fo.children() != "/a(d) /top.txt" {
			t.Errorf("%s = %+v", p, fo)
		}
	}
	// An empty repository has its root; nothing else is a folder.
	var empty folderInfoJSON
	mustDo(t, 200, "GET", w.storage("files-q"), "", w.dana).json(t, &empty)
	if empty.Path != "/" || len(empty.Children) != 0 || empty.Created == "" {
		t.Errorf("empty repository = %+v", empty)
	}
	for _, p := range []string{"files/nope", "files/a/nope/", "files/a/one.txt/", "files-q/a"} {
		if r := do(t, "GET", w.storage(p), nil, w.dana); r.code != 404 || jfrogError(t, r) == "" {
			t.Errorf("%s = %d %s", p, r.code, r.body)
		}
	}
	h := do(t, "HEAD", w.storage("files/a/one.txt"), nil, w.dana)
	if h.code != 200 || len(h.body) != 0 || h.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.storage.FileInfo+json" {
		t.Errorf("HEAD = %d %v", h.code, h.hdr)
	}

	// Content stored before sha1 and md5 were recorded, and not yet backfilled: they are left out, as on downloads.
	if _, err := w.n.app.Pool.Exec(context.Background(), `UPDATE blobs SET sha1 = NULL, md5 = NULL WHERE digest =
		(SELECT blob_digest FROM artifacts WHERE path = 'top.txt' AND repository_id = $1)`, repoID(t, w, "files")); err != nil {
		t.Fatal(err)
	}
	r = mustDo(t, 200, "GET", w.storage("files/top.txt"), "", w.dana)
	fi = fileInfoJSON{}
	r.json(t, &fi)
	if len(fi.Checksums) != 1 || fi.Checksums["sha256"] != sha256Hex([]byte("content of top.txt")) ||
		len(fi.OriginalChecksums) != 1 {
		t.Errorf("file info before the backfill = %s", r.body)
	}
	var l fileListJSON
	mustDo(t, 200, "GET", w.storage("files?list"), "", w.dana).json(t, &l)
	if len(l.Files) != 1 || l.Files[0].SHA1 != "" {
		t.Errorf("listing before the backfill = %+v", l)
	}
}

func repoID(t *testing.T, w *filesWorld, name string) int64 {
	t.Helper()
	rp, err := w.n.app.Repos.Get(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return rp.ID
}

// TestArtifactoryStorageList: ?list, flat and deep, with folders, depth, metadata timestamps and the root path, in
// Artifactory's shape; and its refusals.
func TestArtifactoryStorageList(t *testing.T) {
	w := newFilesWorld(t)
	for _, p := range []string{"a/one.txt", "a/b/two.txt", "top.txt"} {
		mustDo(t, 201, "PUT", w.url+"/generic/files/"+p, "content of "+p, admin)
	}
	mustDo(t, 204, "PUT", w.storage("files/top.txt?properties=team=infra"), "", admin)
	list := func(q string) (fileListJSON, resp) {
		t.Helper()
		var l fileListJSON
		r := mustDo(t, 200, "GET", w.storage("Files-Local/"+q), "", w.dana)
		r.json(t, &l)
		return l, r
	}
	for q, want := range map[string]string{
		"?list":                              "/top.txt",
		"?list&listFolders=1":                "/a /top.txt",
		"a?list&listFolders=1":               "/b /one.txt",
		"a/?list":                            "/one.txt",
		"?list&deep=1":                       "/a/b/two.txt /a/one.txt /top.txt",
		"?list&deep=1&listFolders=1":         "/a /a/b /a/b/two.txt /a/one.txt /top.txt",
		"?list&deep=1&depth=1":               "/top.txt",
		"?list&deep=1&depth=2&listFolders=1": "/a /a/b /a/one.txt /top.txt",
		"?list&deep=1&includeRootPath=1":     "/ /a/b/two.txt /a/one.txt /top.txt",
	} {
		l, r := list(q)
		if got := l.uris(); got != want {
			t.Errorf("%s = %s, want %s", q, got, want)
		}
		if r.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.storage.FileList+json" ||
			!strings.HasPrefix(l.URI, "https://registry.example.org/artifactory/api/storage/Files-Local") || l.Created == "" {
			t.Errorf("%s = %s %v", q, r.body, r.hdr)
		}
	}
	l, _ := list("?list&deep=1&listFolders=1&mdTimestamps=1")
	for _, f := range l.Files {
		switch f.URI {
		case "/top.txt":
			c := []byte("content of top.txt")
			if f.Folder || f.Size != int64(len(c)) || f.SHA1 != sha1Hex(c) || f.SHA2 != sha256Hex(c) || f.MdTimestamps["properties"] != f.LastModified {
				t.Errorf("top.txt = %+v", f)
			}
		case "/a/one.txt":
			if f.MdTimestamps != nil {
				t.Errorf("a file without properties has metadata timestamps: %+v", f)
			}
		case "/a", "/a/b":
			if !f.Folder || f.Size != -1 || f.SHA1 != "" || f.SHA2 != "" || f.LastModified == "" {
				t.Errorf("folder %+v", f)
			}
		}
	}
	// Refused: a file, options that are not 0 or 1, depths out of range, ?list with ?properties, and the info
	// Stashyard does not give.
	for _, q := range []string{"top.txt?list", "?list&deep=2", "?list&depth=0", "?list&depth=33", "?list&depth=x",
		"?list&properties", "?stats", "?lastModified", "?permissions", "?list&mdTimestamps=yes"} {
		if r := do(t, "GET", w.storage("files/"+q), nil, w.dana); r.code != 400 || jfrogError(t, r) == "" {
			t.Errorf("%s = %d %s", q, r.code, r.body)
		}
	}
	// As in Artifactory, listings need a signed-in caller, even of a repository anyone may read.
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/p.bin", "public", admin)
	mustDo(t, 200, "GET", w.storage("pubfiles/p.bin"), "", nil)
	if r := do(t, "GET", w.storage("pubfiles?list"), nil, nil); r.code != 401 || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous listing = %d %s", r.code, r.body)
	}
	if l, _ := func() (fileListJSON, resp) {
		var l fileListJSON
		r := mustDo(t, 200, "GET", w.storage("pubfiles?list"), "", w.dana)
		r.json(t, &l)
		return l, r
	}(); l.uris() != "/p.bin" {
		t.Errorf("pubfiles = %+v", l)
	}
	// Deep listings go at most 32 levels down unless depth says how far.
	deepPath := strings.Repeat("d/", 32) + "deep.txt"
	mustDo(t, 201, "PUT", w.url+"/generic/files-q/"+deepPath, "x", admin)
	if r := do(t, "GET", w.storage("files-q?list&deep=1"), nil, w.dana); r.code != 400 ||
		!strings.Contains(jfrogError(t, r), "more than 32 levels") {
		t.Errorf("a listing 33 levels deep = %d %s", r.code, r.body)
	}
	var ld fileListJSON
	mustDo(t, 200, "GET", w.storage("files-q?list&deep=1&depth=2&listFolders=1"), "", w.dana).json(t, &ld)
	if ld.uris() != "/d /d/d" {
		t.Errorf("depth 2 = %s", ld.uris())
	}
	mustDo(t, 200, "GET", w.storage("files-q/d?list&deep=1"), "", w.dana)
}

// TestArtifactoryStorageBounds: a listing or folder info with more entries than artifactory.listing.maxEntries is
// refused (400) before anything is written. For a caller whose grants are limited to some paths, the bound counts
// every file read under the folder, also those the caller may not read, so the work stays bounded.
func TestArtifactoryStorageBounds(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) { c.Artifactory.Listing.MaxEntries = 3 })
	for i := range 4 {
		mustDo(t, 201, "PUT", w.url+fmt.Sprintf("/generic/files/many/f%d.txt", i), "x", admin)
	}
	mustDo(t, 201, "PUT", w.url+"/generic/files/few/a.txt", "x", admin)
	for _, q := range []string{"files/many", "files/many?list", "files/many?list&deep=1", "files?list&deep=1"} {
		r := do(t, "GET", w.storage(q), nil, w.dana)
		if r.code != 400 || !strings.Contains(jfrogError(t, r), "more than 3 entries (artifactory.listing.maxEntries)") {
			t.Errorf("%s = %d %s", q, r.code, r.body)
		}
	}
	for _, q := range []string{"files", "files?list&listFolders=1", "files/few?list&deep=1", "files/many/f1.txt"} {
		mustDo(t, 200, "GET", w.storage(q), "", w.dana)
	}
	// Three entries, with the root path a fourth.
	mustDo(t, 201, "PUT", w.url+"/generic/files/three/a.txt", "x", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/files/three/b.txt", "x", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/files/three/c.txt", "x", admin)
	mustDo(t, 200, "GET", w.storage("files/three?list"), "", w.dana)
	if r := do(t, "GET", w.storage("files/three?list&includeRootPath=1"), nil, w.dana); r.code != 400 {
		t.Errorf("four entries = %d %s", r.code, r.body)
	}
	// parts: dana may read pub/ only. One file there, four elsewhere: the folder info of the root reads past the
	// bound for dana, not for the admin, who may read everything and gets it from one grouping query.
	mustDo(t, 201, "PUT", w.url+"/generic/parts/pub/x.bin", "x", admin)
	for i := range 3 {
		mustDo(t, 201, "PUT", w.url+fmt.Sprintf("/generic/parts/priv/%d.bin", i), "x", admin)
	}
	if r := do(t, "GET", w.storage("parts"), nil, w.dana); r.code != 400 || !strings.Contains(jfrogError(t, r), "maxEntries") {
		t.Errorf("parts for dana = %d %s", r.code, r.body)
	}
	var fo folderInfoJSON
	mustDo(t, 200, "GET", w.storage("parts"), "", admin).json(t, &fo)
	if fo.children() != "/priv(d) /pub(d)" {
		t.Errorf("parts for the admin = %s", fo.children())
	}
	var pub folderInfoJSON
	mustDo(t, 200, "GET", w.storage("parts/pub"), "", w.dana).json(t, &pub)
	if pub.children() != "/x.bin" {
		t.Errorf("parts/pub for dana = %s", pub.children())
	}
}

// TestArtifactoryStorageCachesAndFormats: a remote's cached files are listed under <remote>-cache only, and only
// what is cached; a virtual repository stores nothing of its own; the folders a format hides are absent, exactly as
// if they did not exist.
func TestArtifactoryStorageCachesAndFormats(t *testing.T) {
	w := newFilesWorld(t)
	w.putRaw(t, "npmremote", "left-pad/-/left-pad-1.0.0.tgz", "cached tarball")
	w.putRaw(t, "npmremote", "_npm/left-pad.json", "cached metadata")
	w.putRaw(t, "npmloc", "pkg/-/pkg-1.0.0.tgz", "tarball")
	w.putRaw(t, "npmloc", "_npm/pkg.json", "metadata")
	w.putRaw(t, "npmloc", "pkg/_npm/inner.json", "metadata")
	var l fileListJSON
	mustDo(t, 200, "GET", w.storage("npmremote-cache?list&deep=1&listFolders=1"), "", w.dana).json(t, &l)
	if l.uris() != "/left-pad /left-pad/- /left-pad/-/left-pad-1.0.0.tgz" ||
		!strings.HasSuffix(l.URI, "/api/storage/npmremote-cache") {
		t.Errorf("the cache = %s %s", l.URI, l.uris())
	}
	var fi fileInfoJSON
	mustDo(t, 200, "GET", w.storage("npmremote-cache/left-pad/-/left-pad-1.0.0.tgz"), "", w.dana).json(t, &fi)
	if fi.Repo != "npmremote-cache" || !strings.HasSuffix(fi.DownloadURI, "/artifactory/npmremote-cache/left-pad/-/left-pad-1.0.0.tgz") {
		t.Errorf("a cached file = %+v", fi)
	}
	for _, key := range []string{"npmremote", "npmvirt", "libs-virt", "gremote"} {
		for _, q := range []string{"", "?list", "/x?properties"} {
			r := do(t, "GET", w.storage(key+q), nil, w.dana)
			if r.code != 400 || jfrogError(t, r) == "" {
				t.Errorf("%s%s = %d %s", key, q, r.code, r.body)
			}
		}
	}
	if r := do(t, "GET", w.storage("npmremote"), nil, w.dana); !strings.Contains(jfrogError(t, r), "npmremote-cache") {
		t.Errorf("a remote's key = %s", r.body)
	}
	// Folders the format hides: not listed, and absent like a folder that does not exist.
	var root folderInfoJSON
	mustDo(t, 200, "GET", w.storage("npmloc"), "", w.dana).json(t, &root)
	if root.children() != "/pkg(d)" {
		t.Errorf("npmloc = %s", root.children())
	}
	var deep fileListJSON
	mustDo(t, 200, "GET", w.storage("npmloc?list&deep=1&listFolders=1"), "", w.dana).json(t, &deep)
	if deep.uris() != "/pkg /pkg/- /pkg/-/pkg-1.0.0.tgz" {
		t.Errorf("npmloc deep = %s", deep.uris())
	}
	for _, q := range []string{"", "?list", "?list&deep=1", "?properties"} {
		for hidden, missing := range map[string]string{"npmloc/_npm": "npmloc/_nothing", "npmloc/_npm/pkg.json": "npmloc/_npm/nothing.json",
			"npmloc/pkg/_npm/inner.json": "npmloc/pkg/nothing.json", "npmloc/pkg/_npm": "npmloc/pkg/nothing"} {
			h, m := do(t, "GET", w.storage(hidden+q), nil, w.dana), do(t, "GET", w.storage(missing+q), nil, w.dana)
			if h.code != 404 || h.code != m.code || !bytes.Equal(h.body, m.body) || !sameHeaders(h.hdr, m.hdr) {
				t.Errorf("%s%s = %d %s; %s %d %s", hidden, q, h.code, h.body, missing, m.code, m.body)
			}
		}
	}
	// Even for the admin, who may read everything.
	mustDo(t, 404, "GET", w.storage("npmloc/_npm/pkg.json"), "", admin)
}

// TestArtifactoryStorageProperties: properties read, set and deleted through api/storage, one value per key, with
// annotate needed on every file changed, audited as through /api/v1.
func TestArtifactoryStorageProperties(t *testing.T) {
	w := newFilesWorld(t)
	for _, p := range []string{"app/1.0/app.jar", "app/1.0/app.pom", "app/2.0/app.jar", "big/a", "big/b", "big/c", "big/d"} {
		mustDo(t, 201, "PUT", w.url+"/generic/files/"+p, "content of "+p, admin)
	}
	mustDo(t, 201, "POST", w.url+"/api/v1/permissions", `{"name":"dana-annotate","repositories":["files"],
		"grants":[{"user":"dana","actions":["annotate"]}]}`, admin)
	props := func(path string) map[string][]string {
		t.Helper()
		var out struct {
			URI        string
			Properties map[string][]string
		}
		r := do(t, "GET", w.storage("files/"+path+"?properties"), nil, w.dana)
		if r.code == 404 {
			return nil
		}
		if r.code != 200 || r.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.storage.ItemProperties+json" {
			t.Fatalf("properties of %s = %d %s", path, r.code, r.body)
		}
		r.json(t, &out)
		if out.URI != "https://registry.example.org/artifactory/api/storage/files/"+path {
			t.Errorf("uri = %s", out.URI)
		}
		return out.Properties
	}
	// None yet: 404, which the JFrog CLI reads as none.
	if r := do(t, "GET", w.storage("files/app/1.0/app.jar?properties"), nil, w.dana); r.code != 404 ||
		jfrogError(t, r) != "not found: no properties found" {
		t.Errorf("no properties = %d %s", r.code, r.body)
	}
	// Set, with ';' or '|' between properties and '\' escaping the separators in values.
	mustDo(t, 204, "PUT", w.storage(`files/app/1.0/app.jar?properties=build.name=app;build.number=1|note=a\,b\=c`), "", w.dana)
	if got := fmt.Sprint(props("app/1.0/app.jar")); got != "map[build.name:[app] build.number:[1] note:[a,b=c]]" {
		t.Errorf("after PUT: %s", got)
	}
	if got := fmt.Sprint(func() map[string][]string {
		var out struct{ Properties map[string][]string }
		mustDo(t, 200, "GET", w.storage("files/app/1.0/app.jar?properties=build.name,other"), "", w.dana).json(t, &out)
		return out.Properties
	}()); got != "map[build.name:[app]]" {
		t.Errorf("one key: %s", got)
	}
	if r := do(t, "GET", w.storage("files/app/1.0/app.jar?properties=other"), nil, w.dana); r.code != 404 {
		t.Errorf("a key it does not have = %d", r.code)
	}
	// A later PUT changes the keys it names and keeps the others.
	mustDo(t, 204, "PUT", w.storage("files/app/1.0/app.jar?properties=build.number=2"), "", w.dana)
	if got := fmt.Sprint(props("app/1.0/app.jar")); got != "map[build.name:[app] build.number:[2] note:[a,b=c]]" {
		t.Errorf("after a second PUT: %s", got)
	}
	mustDo(t, 204, "DELETE", w.storage("files/app/1.0/app.jar?properties=note,build.number"), "", w.dana)
	if got := fmt.Sprint(props("app/1.0/app.jar")); got != "map[build.name:[app]]" {
		t.Errorf("after DELETE: %s", got)
	}
	// /api/v1 sees the same.
	var v1 struct{ Properties map[string]string }
	mustDo(t, 200, "GET", w.url+"/api/v1/repositories/files/artifact?path=app/1.0/app.jar", "", admin).json(t, &v1)
	if fmt.Sprint(v1.Properties) != "map[build.name:app]" {
		t.Errorf("/api/v1 = %v", v1.Properties)
	}
	// A folder: every file under it (recursive is the default); recursive=0 is refused, folders have none.
	mustDo(t, 204, "PUT", w.storage("files/app?properties=release=yes"), "", w.dana)
	for _, p := range []string{"app/1.0/app.jar", "app/1.0/app.pom", "app/2.0/app.jar"} {
		if props(p)["release"] == nil {
			t.Errorf("%s has no release property", p)
		}
	}
	mustDo(t, 204, "DELETE", w.storage("files/app/1.0?properties=release&recursive=1"), "", w.dana)
	if props("app/1.0/app.pom") != nil || props("app/2.0/app.jar")["release"] == nil {
		t.Error("a recursive DELETE")
	}
	if r := do(t, "PUT", w.storage("files/app?properties=x=y&recursive=0"), nil, w.dana); r.code != 400 ||
		!strings.Contains(jfrogError(t, r), "folders have no properties") {
		t.Errorf("recursive=0 on a folder = %d %s", r.code, r.body)
	}
	if props("app") != nil {
		t.Error("a folder has properties")
	}
	// Bounded like a folder delete (artifactory.folderDelete.maxFiles, 3 here): nothing changes past it.
	if r := do(t, "PUT", w.storage("files/big?properties=x=y"), nil, w.dana); r.code != 409 {
		t.Errorf("a folder of 4 files = %d %s", r.code, r.body)
	}
	if props("big/a") != nil {
		t.Error("a refused folder change changed a file")
	}
	// Refused before anything is looked up: several values, a key twice, bad keys, no properties, other options.
	for _, q := range []string{"properties=k=a,b", "properties=k=a;k=b", "properties=bad%20key=v", "properties=",
		"properties=novalue", "properties=k=v&recursive=2", "list"} {
		r := do(t, "PUT", w.storage("files/app/1.0/app.jar?"+q), nil, w.dana)
		if r.code != 400 || jfrogError(t, r) == "" {
			t.Errorf("PUT ?%s = %d %s", q, r.code, r.body)
		}
	}
	if r := do(t, "PUT", w.storage("files/app/1.0/app.jar?properties=k=a,b"), nil, w.dana); !strings.Contains(jfrogError(t, r),
		"multi-valued properties are not supported yet") {
		t.Errorf("multi-valued = %s", r.body)
	}
	for _, q := range []string{"properties=", ""} {
		if r := do(t, "DELETE", w.storage("files/app/1.0/app.jar?"+q), nil, w.dana); r.code != 400 {
			t.Errorf("DELETE ?%s = %d %s", q, r.code, r.body)
		}
	}
	// Readable but not annotatable: 403 (401 to an anonymous caller); a virtual repository: 400.
	mustDo(t, 201, "PUT", w.url+"/generic/ro-files/r.bin", "r", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/p.bin", "p", admin)
	for _, c := range []struct {
		method, path string
		hdr          map[string]string
		code         int
	}{
		{"PUT", "ro-files/r.bin?properties=a=b", w.dana, 403},
		{"DELETE", "ro-files/r.bin?properties=a", w.dana, 403},
		{"PUT", "files/app/1.0/app.jar?properties=a=b", w.danaRO, 403},
		{"PUT", "pubfiles/p.bin?properties=a=b", nil, 401},
		{"PUT", "gv/x?properties=a=b", w.dana, 400},
	} {
		r := do(t, c.method, w.storage(c.path), nil, c.hdr)
		if r.code != c.code || jfrogError(t, r) == "" {
			t.Errorf("%s %s = %d %s, want %d", c.method, c.path, r.code, r.body, c.code)
		}
	}
	// Audited as through /api/v1, marked as made through this API.
	var audit struct {
		Entries []struct {
			Action, Target string
			Details        map[string]any
		}
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=artifact.properties", "", admin).json(t, &audit)
	found := false
	for _, e := range audit.Entries {
		if e.Target == "files/app/1.0/app.jar" && e.Details["api"] == "artifactory" && fmt.Sprint(e.Details["set"]) == "map[build.number:2]" {
			found = true
		}
	}
	if !found {
		t.Errorf("audit = %+v", audit)
	}
}

// TestArtifactoryStorageHiddenEqualsMissing extends the leak matrix to the storage API: info, listings and
// properties of a repository, folder or file the caller may not read answer byte for byte like those of a
// repository that does not exist; listings and folder info show nothing hidden, in entries, folders or times; and a
// TestArtifactoryStorageHiddenPastBound: a folder holding more files than the bounds, none of which the caller may
// read, answers exactly like one that does not exist (not 400 or 409, which would show that it exists), for info,
// listings, property changes and a folder delete; and nothing is changed. The root of a repository the caller may
// read always exists: past the bound it stays 400.
func TestArtifactoryStorageHiddenPastBound(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) { c.Artifactory.Listing.MaxEntries = 3 }) // folderDelete.maxFiles is 3
	for i := range 5 {
		mustDo(t, 201, "PUT", w.url+fmt.Sprintf("/generic/parts/priv/%d.bin", i), "private", admin)
	}
	mustDo(t, 201, "PUT", w.url+"/generic/parts/pub/x.bin", "public", admin)
	callers := map[string]map[string]string{"anonymous": nil, "dana": w.dana, "dana's read-only key": w.danaRO}
	for _, v := range []struct{ method, url string }{
		{"GET", w.storage("%s")}, {"GET", w.storage("%s?list")}, {"GET", w.storage("%s?list&deep=1&listFolders=1")},
		{"PUT", w.storage("%s?properties=k=v")}, {"DELETE", w.storage("%s?properties=k")},
		{"DELETE", w.url + "/artifactory/%s"},
	} {
		for name, hdr := range callers {
			ref := do(t, v.method, fmt.Sprintf(v.url, "parts/nothing"), nil, hdr)
			want := http.StatusNotFound
			if hdr == nil {
				want = http.StatusUnauthorized
			}
			if ref.code != want {
				t.Fatalf("%s %s, %s: missing = %d %s", v.method, v.url, name, ref.code, ref.body)
			}
			for _, p := range []string{"parts/priv", "parts/priv/"} {
				got := do(t, v.method, fmt.Sprintf(v.url, p), nil, hdr)
				if got.code != ref.code || string(got.body) != string(ref.body) || !sameHeaders(got.hdr, ref.hdr) {
					t.Errorf("%s %s, %s: %d %s %v; missing: %d %s %v", v.method, fmt.Sprintf(v.url, p), name,
						got.code, got.body, got.hdr, ref.code, ref.body, ref.hdr)
				}
			}
		}
	}
	for i := range 5 {
		mustDo(t, 200, "GET", w.url+fmt.Sprintf("/generic/parts/priv/%d.bin", i), "", admin)
	}
	var v1 struct{ Properties map[string]string }
	mustDo(t, 200, "GET", w.url+"/api/v1/repositories/parts/artifact?path=priv/0.bin", "", admin).json(t, &v1)
	if len(v1.Properties) != 0 {
		t.Errorf("parts/priv/0.bin = %v", v1.Properties)
	}
	if r := do(t, "GET", w.storage("parts"), nil, w.dana); r.code != 400 || !strings.Contains(jfrogError(t, r), "maxEntries") {
		t.Errorf("the root past the bound = %d %s", r.code, r.body)
	}
}

// hidden repository takes as many lookups of a name as a missing one.
func TestArtifactoryStorageHiddenEqualsMissing(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) {
		c.Artifactory.Aliases = map[string]string{"Files-Local": "files", "Secret-Local": "secret", "Gone-Local": "gone"}
	})
	mustDo(t, 201, "PUT", w.url+"/generic/secret/s.bin", "secret", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/pub/x.bin", "public", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/mix/a1.bin", "readable", admin)
	time.Sleep(5 * time.Millisecond)
	// Written last, so the newest files of parts and parts/mix are hidden from dana.
	mustDo(t, 201, "PUT", w.url+"/generic/parts/priv/x.bin", "private", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/mix/b1.bin", "private", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/other.bin", "private", admin)
	mustDo(t, 204, "PUT", w.storage("parts/priv/x.bin?properties=k=v"), "", admin)
	callers := map[string]map[string]string{"anonymous": nil, "dana": w.dana, "dana's read-only key": w.danaRO}
	hidden := []string{"secret/s.bin", "secret/missing.bin", "secret/dir/", "secret", "secret/", "parts/priv/x.bin",
		"parts/priv/", "parts/priv", "parts/other.bin", "parts/mix/b1.bin", "Secret-Local/s.bin"}
	missing := []string{"no-such-repo/s.bin", "no-such-repo", "No-Such-Local/s.bin", "ghost-cache/s.bin", "UPPER/x",
		"parts/nothing", "parts/nothing/", "parts/pub/nothing.bin", strings.Repeat("x", 3000) + "/a"}
	for _, v := range []struct{ method, query string }{
		{"GET", ""}, {"HEAD", ""}, {"GET", "?list"}, {"GET", "?list&deep=1&listFolders=1"}, {"GET", "?properties"},
		{"GET", "?properties=k"}, {"PUT", "?properties=k=v"}, {"DELETE", "?properties=k"}, {"PUT", "?properties=k=v&recursive=0"},
	} {
		for name, hdr := range callers {
			ref := do(t, v.method, w.storage("no-such-repo/a/b.txt"+v.query), nil, hdr)
			want := http.StatusNotFound
			if hdr == nil {
				want = http.StatusUnauthorized
			}
			if ref.code != want {
				t.Fatalf("%s %s %s: missing = %d %s", v.method, v.query, name, ref.code, ref.body)
			}
			for _, p := range append(hidden, missing...) {
				got := do(t, v.method, w.storage(p+v.query), nil, hdr)
				if got.code != ref.code || string(got.body) != string(ref.body) || !sameHeaders(got.hdr, ref.hdr) {
					t.Errorf("%s %s%s, %s: %d %s %v; a missing repository: %d %s %v", v.method, firstN(p, 40), v.query, name,
						got.code, got.body, got.hdr, ref.code, ref.body, ref.hdr)
				}
			}
		}
	}
	// Nothing was changed.
	var v1 struct{ Properties map[string]string }
	mustDo(t, 200, "GET", w.url+"/api/v1/repositories/parts/artifact?path=priv/x.bin", "", admin).json(t, &v1)
	if fmt.Sprint(v1.Properties) != "map[k:v]" {
		t.Errorf("parts/priv/x.bin = %v", v1.Properties)
	}

	// What dana may read of parts shows nothing else: no entry, no folder, no time of a hidden file.
	pubX, _ := w.n.app.Artifacts.Get(context.Background(), repoID(t, w, "parts"), "pub/x.bin")
	mixA, _ := w.n.app.Artifacts.Get(context.Background(), repoID(t, w, "parts"), "mix/a1.bin")
	var root folderInfoJSON
	mustDo(t, 200, "GET", w.storage("parts"), "", w.dana).json(t, &root)
	if root.children() != "/mix(d) /pub(d)" || !parseStamp(t, root.LastModified).Equal(mixA.UpdatedAt.Truncate(time.Millisecond)) ||
		!parseStamp(t, root.Created).Equal(pubX.CreatedAt.Truncate(time.Millisecond)) {
		t.Errorf("parts for dana = %+v; newest readable %v", root, mixA.UpdatedAt)
	}
	var mix folderInfoJSON
	mustDo(t, 200, "GET", w.storage("parts/mix"), "", w.dana).json(t, &mix)
	if mix.children() != "/a1.bin" || !parseStamp(t, mix.LastModified).Equal(mixA.UpdatedAt.Truncate(time.Millisecond)) {
		t.Errorf("parts/mix for dana = %+v", mix)
	}
	for q, want := range map[string]string{
		"parts?list&deep=1&listFolders=1&includeRootPath=1": "/ /mix /mix/a1.bin /pub /pub/x.bin",
		"parts?list&listFolders=1":                          "/mix /pub",
		"parts/mix?list":                                    "/a1.bin",
	} {
		var l fileListJSON
		mustDo(t, 200, "GET", w.storage(q), "", w.dana).json(t, &l)
		if l.uris() != want {
			t.Errorf("%s = %s, want %s", q, l.uris(), want)
		}
		for _, f := range l.Files {
			if f.Folder && !parseStamp(t, f.LastModified).Before(time.Now()) {
				t.Errorf("%s: %+v", q, f)
			}
			if f.URI == "/mix" && !parseStamp(t, f.LastModified).Equal(mixA.UpdatedAt.Truncate(time.Millisecond)) {
				t.Errorf("%s: /mix shows a hidden file's time: %+v", q, f)
			}
		}
	}
	// The admin sees everything.
	var all folderInfoJSON
	mustDo(t, 200, "GET", w.storage("parts"), "", admin).json(t, &all)
	if all.children() != "/mix(d) /other.bin /priv(d) /pub(d)" {
		t.Errorf("parts for the admin = %s", all.children())
	}

	// A hidden and a missing repository cost the same lookups of a name, and no definition.
	repos := w.n.app.Repos
	defer repos.SetTTL(time.Hour)()
	repos.Forget()
	do(t, "GET", w.storage("no-such-repo"), nil, w.dana)
	before := repos.Loads()
	probes := func(key string) int64 {
		p := repos.Probes()
		do(t, "GET", w.storage(key+"/a?list"), nil, w.dana)
		return repos.Probes() - p
	}
	for range 3 {
		for hiddenKey, missingKey := range map[string]string{"secret": "no-such-repo", "Secret-Local": "Gone-Local",
			"secret-cache": "ghost-cache"} {
			if h, m := probes(hiddenKey), probes(missingKey); h != m || h == 0 {
				t.Errorf("%s took %d lookups of a name, %s %d: want the same, at least one", hiddenKey, h, missingKey, m)
			}
		}
	}
	if n := repos.Loads() - before; n != 0 {
		t.Errorf("looking up names seen before read %d definitions, want none", n)
	}
}

func firstN(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}
