// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"maps"
	"net/http"
	"strings"
	"testing"
)

// TestArtifactoryCopyMove covers POST api/copy and api/move: a copy is a deploy through the target's handler (its
// permission, overwrite and quota checks), a move then deletes the source through its handler, properties go with
// the file, and a hidden source or target answers like a missing one.
func TestArtifactoryCopyMove(t *testing.T) {
	w := newFilesWorld(t)
	post := func(op, src, query string, hdr map[string]string) resp {
		t.Helper()
		return do(t, "POST", w.url+"/artifactory/api/"+op+"/"+src+"?"+query, nil, hdr)
	}
	ok := func(r resp) string {
		t.Helper()
		var m struct {
			Messages []struct{ Level, Message string }
		}
		if r.code != http.StatusOK || json.Unmarshal(r.body, &m) != nil || len(m.Messages) != 1 ||
			m.Messages[0].Level != "INFO" {
			t.Fatalf("not a success: %d %s", r.code, r.body)
		}
		return m.Messages[0].Message
	}
	content := func(repo, path string) string {
		t.Helper()
		r := do(t, "GET", w.url+"/generic/"+repo+"/"+path, nil, admin)
		if r.code != http.StatusOK {
			return ""
		}
		return string(r.body)
	}
	props := func(repo, path string) map[string]string {
		t.Helper()
		var a struct{ Properties map[string]string }
		mustDo(t, 200, "GET", w.url+"/api/v1/repositories/"+repo+"/artifact?path="+path, "", admin).json(t, &a)
		return a.Properties
	}
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/c/a.txt;team=core", "aaa", w.dana)
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/c/sub/b.txt", "bbb", w.dana)
	mustDo(t, 201, "PUT", w.url+"/artifactory/secret/s.bin", "secret", admin)

	if r := post("copy", "files/c/a.txt", "to=/files/d/a.txt", nil); r.code != 401 || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous = %d %s", r.code, r.body)
	}
	// A file, to a new path, with its properties; through an alias, without the leading '/' as jf sends it.
	if msg := ok(post("copy", "files/c/a.txt", "to=Files-Local/d/a2.txt", w.dana)); !strings.Contains(msg, "1 artifacts") {
		t.Errorf("copy message = %q", msg)
	}
	if content("files", "d/a2.txt") != "aaa" || !maps.Equal(props("files", "d/a2.txt"), map[string]string{"team": "core"}) {
		t.Errorf("copied file = %q %v", content("files", "d/a2.txt"), props("files", "d/a2.txt"))
	}
	// Into a folder (a trailing '/'), keeping its name.
	ok(post("copy", "files/c/a.txt", "to=/files/e/", w.dana))
	if content("files", "e/a.txt") != "aaa" || content("files", "c/a.txt") != "aaa" {
		t.Error("copy into a folder")
	}
	// A folder: its files keep their paths below it.
	if msg := ok(post("copy", "files/c", "to=/files/f&suppressLayouts=1&failFast=0", w.dana)); !strings.Contains(msg, "2 artifacts") {
		t.Errorf("folder copy message = %q", msg)
	}
	if content("files", "f/a.txt") != "aaa" || content("files", "f/sub/b.txt") != "bbb" {
		t.Error("folder copy")
	}
	ok(post("copy", "files/c/", "to=/files/g/", w.dana))
	if content("files", "g/c/sub/b.txt") != "bbb" {
		t.Error("folder copy into a folder")
	}
	// A dry run checks and writes nothing.
	if msg := ok(post("copy", "files/c", "to=/files/h&dry=1", w.dana)); !strings.Contains(msg, "dry run: 2 files") {
		t.Errorf("dry run = %q", msg)
	}
	mustDo(t, 404, "GET", w.url+"/generic/files/h/a.txt", "", admin)

	// The deploy's own checks: overwrite rules (a different file at the target), the quota, deploy permission.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/x/a.txt", "different", w.dana)
	if r := post("copy", "files/c/a.txt", "to=/files/x/a.txt", w.dana); r.code != 409 || jfrogError(t, r) == "" {
		t.Errorf("onto a different file = %d %s", r.code, r.body)
	}
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/q/1.bin", "12345678", w.dana)
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/q/2.bin", "87654321", w.dana)
	r := post("copy", "files/q", "to=/files-q/q", w.dana)
	if r.code != 413 || !strings.Contains(jfrogError(t, r), "1 of 2 files copied") {
		t.Errorf("past the quota = %d %s", r.code, r.body)
	}
	if r := post("copy", "files/c/a.txt", "to=/ro-files/a.txt", w.dana); r.code != 403 || jfrogError(t, r) == "" {
		t.Errorf("to a repository dana may only read = %d %s", r.code, r.body)
	}
	if r := post("copy", "files/c/a.txt", "to=/files/c/a.txt", w.dana); r.code != 400 || jfrogError(t, r) == "" {
		t.Errorf("onto itself = %d %s", r.code, r.body)
	}
	if r := post("copy", "files/c", "to=/files/c/inner", w.dana); r.code != 400 || !strings.Contains(jfrogError(t, r), "into itself") {
		t.Errorf("a folder into itself = %d %s", r.code, r.body)
	}

	// Hidden equals missing, for the source and the target.
	hidden, missing := post("copy", "secret/s.bin", "to=/files/s.bin", w.dana), post("copy", "nosuch/s.bin", "to=/files/s.bin", w.dana)
	if hidden.code != 404 || string(hidden.body) != string(missing.body) {
		t.Errorf("hidden source = %d %s, missing = %d %s", hidden.code, hidden.body, missing.code, missing.body)
	}
	hidden, missing = post("copy", "files/c/a.txt", "to=/secret/a.txt", w.dana), post("copy", "files/c/a.txt", "to=/nosuch/a.txt", w.dana)
	if hidden.code != 404 || string(hidden.body) != string(missing.body) {
		t.Errorf("hidden target = %d %s, missing = %d %s", hidden.code, hidden.body, missing.code, missing.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/secret/a.txt", "", admin)

	// Refused before anything is looked up.
	for _, c := range []struct{ op, src, query string }{
		{"copy", "files/c/a.txt", ""},
		{"copy", "files/c/a.txt", "to=/files/y&dry=maybe"},
		{"copy", "files/c/a.txt", "to=/files/y&atomic=1"},
		{"copy", "files/c/a.txt", "to=/files/y&to=/files/z"},
		{"copy", "files/c/a.txt;k=v", "to=/files/y"},
		{"move", "files/", "to=/files-q/all"},
		// No repository in the target.
		{"copy", "files/c/a.txt", "to=//x"},
		{"copy", "files/c/a.txt", "to=//"},
		{"copy", "files/c/a.txt", "to=///"},
	} {
		if r := post(c.op, c.src, c.query, w.dana); r.code != 400 || jfrogError(t, r) == "" {
			t.Errorf("%s %s?%s = %d %s", c.op, c.src, c.query, r.code, r.body)
		}
	}
	if r := post("copy", "npmloc/p/-/p-1.0.0.tgz", "to=/npmloc/q.tgz", w.dana); r.code != 405 || jfrogError(t, r) == "" {
		t.Errorf("an npm repository = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", w.url+"/artifactory/api/copy/files/c/a.txt?to=/files/y", nil, w.dana); r.code != 405 {
		t.Errorf("GET = %d %s", r.code, r.body)
	}

	// A move deletes the source through its handler.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/m/a.txt;stage=dev", "mmm", w.dana)
	if msg := ok(post("move", "files/m/a.txt", "to=/files/n/a.txt", w.dana)); !strings.Contains(msg, "moved") {
		t.Errorf("move message = %q", msg)
	}
	if content("files", "n/a.txt") != "mmm" || content("files", "m/a.txt") != "" ||
		!maps.Equal(props("files", "n/a.txt"), map[string]string{"stage": "dev"}) {
		t.Error("move")
	}
	// A move needs delete on every source file before anything is copied: dana may only read ro-files.
	mustDo(t, 201, "PUT", w.url+"/artifactory/ro-files/r.txt", "rrr", admin)
	if r := post("move", "ro-files/r.txt", "to=/files/r.txt", w.dana); r.code != 403 || jfrogError(t, r) == "" {
		t.Errorf("move without delete = %d %s", r.code, r.body)
	}
	if content("files", "r.txt") != "" || content("ro-files", "r.txt") != "rrr" {
		t.Error("a refused move changed something")
	}
	// A remote's cache is filled from its upstream only.
	mustDo(t, 200, "GET", w.url+"/generic/gremote/tool.bin", "", w.dana)
	ok(post("copy", "gremote-cache/tool.bin", "to=/files/tool.bin", w.dana))
	if content("files", "tool.bin") != "from upstream" {
		t.Error("copy from a remote's cache")
	}
	if r := post("move", "gremote-cache/tool.bin", "to=/files/tool2.bin", w.dana); r.code != 405 || jfrogError(t, r) == "" {
		t.Errorf("move from a cache = %d %s", r.code, r.body)
	}
	if r := post("copy", "files/c/a.txt", "to=/gremote-cache/a.txt", w.dana); r.code != 405 || jfrogError(t, r) == "" {
		t.Errorf("copy into a cache = %d %s", r.code, r.body)
	}

	// A move whose delete the source refuses (a legal hold): the copy is made, the source stays, and the answer says so.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/held/h.txt", "hhh", w.dana)
	mustDo(t, 200, "PUT", w.url+"/api/v1/repositories/files/legal-hold?path=held/h.txt", "", admin)
	if r := post("move", "files/held/h.txt", "to=/files/unheld/h.txt", w.dana); r.code < 400 ||
		!strings.Contains(jfrogError(t, r), "copied, but the source was not deleted") {
		t.Errorf("move of a held file = %d %s", r.code, r.body)
	}
	if content("files", "held/h.txt") != "hhh" || content("files", "unheld/h.txt") != "hhh" {
		t.Error("move of a held file: the source or the copy is missing")
	}

	// The caller is the request's, however it authenticated: a password, X-JFrog-Art-Api. A portal session's cookie
	// is ignored under the prefix, so it copies nothing.
	ok(post("copy", "files/c/a.txt", "to=/files/pw/a.txt", map[string]string{"Authorization": "Basic " + basic("dana", userPW)}))
	ok(post("copy", "files/c/a.txt", "to=/files/art/a.txt", map[string]string{"X-JFrog-Art-Api": strings.TrimPrefix(w.dana["Authorization"], "Bearer ")}))
	if content("files", "pw/a.txt") != "aaa" || content("files", "art/a.txt") != "aaa" {
		t.Error("copies with a password and with X-JFrog-Art-Api")
	}
	if r := post("copy", "files/c/a.txt", "to=/files/cookie/a.txt", cookieHdr(login(t, w.url, "dana", userPW), true)); r.code != 401 {
		t.Errorf("with a session cookie = %d %s", r.code, r.body)
	}

	// The deploys and deletes are audited as natively, marked as made through this API.
	var audit struct {
		Entries []struct {
			Action, Target string
			Details        map[string]any
		}
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=artifact.delete", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "files/m/a.txt" || audit.Entries[0].Details["api"] != "artifactory" {
		t.Errorf("delete audit = %+v", audit.Entries)
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=artifact.upload", "", admin).json(t, &audit)
	marked := map[string]bool{}
	for _, e := range audit.Entries {
		marked[e.Target] = e.Details["api"] == "artifactory"
	}
	if !marked["files/n/a.txt"] || !marked["files/f/sub/b.txt"] {
		t.Errorf("upload audit marks = %v", marked)
	}
}

// TestArtifactoryCopyVulnerabilityGate: a file the gate blocks in its repository is not copied or moved out of it,
// nor deployed elsewhere by its checksum: its content would otherwise be stored where the gate may be laxer, or where
// it is stored without its package coordinates, and downloaded from there.
func TestArtifactoryCopyVulnerabilityGate(t *testing.T) {
	w := newFilesWorld(t)
	feed := osvZip(t, osvRecord("GHSA-35jh-r3h4-6jhm", "CVE-2021-23337", "lodash", "HIGH", "4.17.21"))
	mustDo(t, 200, "POST", w.url+"/api/v1/vulnerabilities/import?feed=npm", string(feed), admin)
	uploadPkg(t, w.url, "files", "js/lodash-4.17.20.tgz", "pkg:npm/lodash@4.17.20", nil)
	uploadPkg(t, w.url, "files", "js/lodash-4.17.21.tgz", "pkg:npm/lodash@4.17.21", nil)
	mustDo(t, 403, "GET", w.url+"/artifactory/files/js/lodash-4.17.20.tgz", "", w.dana)

	for _, op := range []string{"copy", "move"} {
		r := do(t, "POST", w.url+"/artifactory/api/"+op+"/files/js/lodash-4.17.20.tgz?to=/pubfiles/lodash.tgz", nil, admin)
		if r.code != 403 || !strings.Contains(jfrogError(t, r), "CVE-2021-23337") {
			t.Errorf("%s of a blocked file = %d %s", op, r.code, r.body)
		}
	}
	// A folder: the files the gate lets out are copied, and the answer names the one it blocks.
	r := do(t, "POST", w.url+"/artifactory/api/copy/files/js?to=/pubfiles/js", nil, admin)
	if r.code != 403 || !strings.Contains(jfrogError(t, r), "1 of 2 files copied") {
		t.Errorf("copy of a folder holding a blocked file = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/pubfiles/lodash.tgz", "", admin)
	mustDo(t, 404, "GET", w.url+"/generic/pubfiles/js/lodash-4.17.20.tgz", "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/pubfiles/js/lodash-4.17.21.tgz", "", admin)
	mustDo(t, 200, "GET", w.url+"/api/v1/repositories/files/artifact?path=js/lodash-4.17.20.tgz", "", admin)

	// A checksum deploy of the blocked content finds no file to deploy from, as for content the caller may not read:
	// the client sends the content instead.
	sum := sha256.Sum256([]byte("content of pkg:npm/lodash@4.17.20"))
	if r := do(t, "PUT", w.url+"/artifactory/pubfiles/again.tgz", nil, withHdr(admin, "X-Checksum-Deploy", "true",
		"X-Checksum-Sha256", hex.EncodeToString(sum[:]))); r.code != 404 || jfrogError(t, r) == "" {
		t.Errorf("checksum deploy of blocked content = %d %s", r.code, r.body)
	}
	mustDo(t, 404, "GET", w.url+"/generic/pubfiles/again.tgz", "", admin)
}
