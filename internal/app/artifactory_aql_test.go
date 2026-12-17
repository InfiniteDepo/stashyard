// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

// aqlJSON is an AQL answer, decoded.
type aqlJSON struct {
	Results []struct {
		Repo, Path, Name, Type, Created, Modified, Updated string
		CreatedBy                                          string `json:"created_by"`
		ModifiedBy                                         string `json:"modified_by"`
		ActualSHA1                                         string `json:"actual_sha1"`
		ActualMD5                                          string `json:"actual_md5"`
		SHA256                                             string
		Size                                               *int64
		Properties                                         []struct{ Key, Value string }
	}
	Range struct {
		StartPos     int `json:"start_pos"`
		EndPos       int `json:"end_pos"`
		Total        int
		Limit        *int
		Notification string
	}
}

// items lists the results as repo:path/name.
func (a aqlJSON) items() string {
	var out []string
	for _, r := range a.Results {
		out = append(out, r.Repo+":"+r.Path+"/"+r.Name)
	}
	return strings.Join(out, " ")
}

func (w *filesWorld) aql(t *testing.T, want int, query string, hdr map[string]string) resp {
	t.Helper()
	return mustDo(t, want, "POST", w.url+"/artifactory/api/search/aql", query, withHdr(hdr, "Content-Type", "text/plain"))
}

func (w *filesWorld) search(t *testing.T, query string, hdr map[string]string) aqlJSON {
	t.Helper()
	var out aqlJSON
	w.aql(t, 200, query, hdr).json(t, &out)
	return out
}

// aqlFiles stores the files the AQL tests search: in files (with a property), the remote gremote's cache, npmloc
// (one in npm's hidden folder), parts (dana may read pub/ only) and secret (which dana may not read).
func aqlFiles(t *testing.T, w *filesWorld) {
	t.Helper()
	for _, p := range []string{"a/one.txt", "a/b/two.txt", "top.txt"} {
		mustDo(t, 201, "PUT", w.url+"/generic/files/"+p, "content of "+p, admin)
	}
	mustDo(t, 204, "PUT", w.storage("files/a/one.txt?properties=team=infra;stage=qa"), "", admin)
	mustDo(t, 200, "GET", w.url+"/generic/gremote/tool.bin", "", admin)
	w.putRaw(t, "npmloc", "pkg/-/pkg-1.0.0.tgz", "tarball")
	w.putRaw(t, "npmloc", "_npm/pkg.json", "metadata")
	mustDo(t, 201, "PUT", w.url+"/generic/parts/pub/x.bin", "public", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/parts/priv/y.bin", "private", admin)
	mustDo(t, 201, "PUT", w.url+"/generic/secret/s.bin", "secret", admin)
}

// TestArtifactoryAQL: the queries the JFrog CLI sends, answered in Artifactory's shape: results named by the key the
// client used (an alias, <remote>-cache), the default and included fields, properties, sort, offset and limit.
func TestArtifactoryAQL(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)

	// jf rt download files/a/ (recursive), with the fields it includes.
	r := w.aql(t, 200, `items.find({"path":{"$ne":"."},"$or":[{"$and":[{"repo":"files","path":{"$match":"a"},"name":{"$match":"*"}}]},`+
		`{"$and":[{"repo":"files","path":{"$match":"a/*"},"name":{"$match":"*"}}]}]}).include("name","repo","path",`+
		`"actual_md5","actual_sha1","sha256","size","type","modified","created","property")`, w.dana)
	var got aqlJSON
	r.json(t, &got)
	if got.items() != "files:a/b/two.txt files:a/one.txt" || got.Range.StartPos != 0 || got.Range.EndPos != 2 ||
		got.Range.Total != 2 || got.Range.Limit != nil || got.Range.Notification != "" {
		t.Fatalf("download a/ = %s", r.body)
	}
	one := got.Results[1]
	content := []byte("content of a/one.txt")
	if one.Type != "file" || one.Size == nil || *one.Size != int64(len(content)) || one.ActualSHA1 != sha1Hex(content) ||
		one.ActualMD5 != md5Hex(content) || one.SHA256 != sha256Hex(content) || one.Created == "" || one.Modified == "" ||
		one.CreatedBy != "" || one.Updated != "" || fmt.Sprint(one.Properties) != "[{stage qa} {team infra}]" ||
		got.Results[0].Properties != nil {
		t.Errorf("a/one.txt = %+v (%s)", one, r.body)
	}
	if ct := r.hdr.Get("Content-Type"); ct != "application/json" || r.hdr.Get("Cache-Control") != "no-store" ||
		r.hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("headers = %v", r.hdr)
	}
	// The fields, in Artifactory's order.
	var raw struct{ Results []json.RawMessage }
	r.json(t, &raw)
	if !regexp.MustCompile(`^\{"repo":"files","path":"a","name":"one.txt","type":"file","size":20,"created":"[^"]+","modified":"[^"]+",` +
		`"actual_md5":"[0-9a-f]{32}","actual_sha1":"[0-9a-f]{40}","sha256":"[0-9a-f]{64}","properties":\[\{"key":"stage","value":"qa"\},` +
		`\{"key":"team","value":"infra"\}\]\}$`).MatchString(string(raw.Results[1])) {
		t.Errorf("a/one.txt = %s", raw.Results[1])
	}

	// Without .include: Artifactory's default fields.
	got = w.search(t, `items.find({"repo":"files","name":"top.txt"})`, w.dana)
	if len(got.Results) != 1 {
		t.Fatalf("top.txt = %+v", got)
	}
	if top := got.Results[0]; top.Path != "." || top.Type != "file" || top.CreatedBy != "bootstrap" ||
		top.ModifiedBy != "bootstrap" || top.Updated == "" || top.ActualSHA1 != "" || top.SHA256 != "" || top.Properties != nil {
		t.Errorf("top.txt = %+v", top)
	}

	// Keys: an alias the client used names the results; a remote's cached files are <remote>-cache, named either way.
	for query, want := range map[string]string{
		`items.find({"repo":"Files-Local","name":"top.txt"})`:                        "Files-Local:./top.txt",
		`items.find({"repo":{"$match":"Files-*"},"name":"top.txt"})`:                 "files:./top.txt",
		`items.find({"repo":"gremote","name":"tool.bin"})`:                           "gremote-cache:./tool.bin",
		`items.find({"repo":"gremote-cache"})`:                                       "gremote-cache:./tool.bin",
		`items.find({"repo":{"$match":"gremote*"}})`:                                 "gremote-cache:./tool.bin",
		`items.find({"repo":"libs-virt"})`:                                           "",
		`items.find({"repo":"files","$or":[{"name":"top.txt","path":"a/b"}]})`:       "files:a/b/two.txt files:./top.txt",
		`items.find({"repo":"files","type":"folder"})`:                               "",
		`items.find({"repo":"files","@team":"infra"})`:                               "files:a/one.txt",
		`items.find({"repo":"files","$or":[{"@team":{"$ne":"infra"}}]})`:             "files:a/b/two.txt files:./top.txt",
		`items.find({"repo":"files","path":{"$match":"*"},"name":{"$nmatch":"t*"}})`: "files:a/one.txt",
	} {
		if got := w.search(t, query, w.dana).items(); got != want {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}

	// Sort, offset and limit, with the range Artifactory gives.
	got = w.search(t, `items.find({"repo":"files"}).sort({"$asc":["name"]}).offset(1).limit(1)`, w.dana)
	if got.items() != "files:./top.txt" || got.Range.StartPos != 1 || got.Range.EndPos != 2 || got.Range.Total != 1 ||
		got.Range.Limit == nil || *got.Range.Limit != 1 || got.Range.Notification != "" {
		t.Errorf("sorted page = %+v", got)
	}
	got = w.search(t, `items.find({"repo":"files"}).sort({"$desc":["name"]})`, w.dana)
	if got.items() != "files:a/b/two.txt files:./top.txt files:a/one.txt" {
		t.Errorf("sorted descending = %s", got.items())
	}

	// A read-only key searches.
	if got := w.search(t, `items.find({"repo":"files","name":"top.txt"})`, w.danaRO).items(); got != "files:./top.txt" {
		t.Errorf("the read-only key = %s", got)
	}

	// Refusals, in Artifactory's error shape.
	r = do(t, "POST", w.url+"/artifactory/api/search/aql", strings.NewReader(`items.find({"repo":"files"})`), nil)
	if r.code != 401 || !strings.Contains(jfrogError(t, r), "signed-in") || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("anonymous = %d %s", r.code, r.body)
	}
	r = do(t, "GET", w.url+"/artifactory/api/search/aql", nil, w.dana)
	if r.code != 405 || r.hdr.Get("Allow") != "POST" {
		t.Errorf("GET = %d %s %v", r.code, r.body, r.hdr)
	}
	for query, msg := range map[string]string{
		`builds.find()`:                                            "only the items domain",
		`items.find({"name":"a"}).transitive()`:                    "transitive",
		`items.find({"artifact.module.build.name":"a"})`:           "other domains",
		`items.find({"name":{"$gt":"a"}})`:                         "does not take $gt",
		`items.find({"name":"a"`:                                   "never closed",
		`items.find().offset(95000)`:                               "at most 100000",
		`items.find({"name":"` + strings.Repeat("x", 6000) + `"})`: "longer than 6000 bytes",
	} {
		r := w.aql(t, 400, query, w.dana)
		if m := jfrogError(t, r); !strings.Contains(m, msg) {
			t.Errorf("%s = %s, want %q", firstN(query, 60), m, msg)
		}
	}
}

// TestArtifactoryAQLBounds: results past artifactory.aql.maxResults are trimmed with Artifactory's notification, a
// .limit above it is lowered to it, and a .limit of the caller's own trims nothing.
func TestArtifactoryAQLBounds(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) { c.Artifactory.AQL.MaxResults = 2 })
	aqlFiles(t, w)
	got := w.search(t, `items.find({"repo":"files"})`, w.dana)
	if len(got.Results) != 2 || got.Range.Total != 2 || got.Range.Notification == "" || got.Range.Limit != nil {
		t.Errorf("past maxResults = %+v", got)
	}
	got = w.search(t, `items.find({"repo":"files"}).limit(2)`, w.dana)
	if len(got.Results) != 2 || got.Range.Notification != "" || *got.Range.Limit != 2 {
		t.Errorf(".limit(2) = %+v", got)
	}
	got = w.search(t, `items.find({"repo":"files"}).limit(5)`, w.dana)
	if len(got.Results) != 2 || got.Range.Notification == "" || *got.Range.Limit != 2 {
		t.Errorf(".limit(5) = %+v", got)
	}
	got = w.search(t, `items.find({"repo":"files"}).limit(3).offset(1)`, w.dana)
	if len(got.Results) != 2 || got.Range.Notification != "" || got.Range.StartPos != 1 || got.Range.EndPos != 3 {
		t.Errorf(".offset(1).limit(3) = %+v", got)
	}
}

// TestArtifactoryAQLHiddenEqualsMissing: a repository the caller may not read takes no part in a query, and naming
// it answers byte for byte what naming one that does not exist answers, after the same lookups; files the caller's
// grants do not cover and folders the format hides never show, nor count.
func TestArtifactoryAQLHiddenEqualsMissing(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) {
		c.Artifactory.Aliases = map[string]string{"Files-Local": "files", "Secret-Local": "secret", "Gone-Local": "gone"}
	})
	aqlFiles(t, w)

	// Every repository dana may read, and nothing else.
	got := w.search(t, `items.find({"repo":{"$match":"*"}}).sort({"$asc":["repo","path","name"]})`, w.dana)
	want := "files:./top.txt files:a/one.txt files:a/b/two.txt gremote-cache:./tool.bin npmloc:pkg/-/pkg-1.0.0.tgz parts:pub/x.bin"
	if got.items() != want || got.Range.Total != 6 {
		t.Errorf("everything for dana = %s (total %d), want %s", got.items(), got.Range.Total, want)
	}
	// The admin sees the other files of parts and secret, but not npm's hidden folder either.
	got = w.search(t, `items.find({"repo":{"$match":"*"}}).sort({"$asc":["repo","path","name"]})`, admin)
	if items := got.items(); !strings.Contains(items, "parts:priv/y.bin") || !strings.Contains(items, "secret:./s.bin") ||
		strings.Contains(items, "_npm") {
		t.Errorf("everything for the admin = %s", items)
	}
	// Paging fills with visible rows only.
	got = w.search(t, `items.find({"repo":"parts"}).limit(1)`, w.dana)
	if got.items() != "parts:pub/x.bin" {
		t.Errorf("parts for dana = %s", got.items())
	}

	queries := []string{
		`items.find({"repo":"%s"})`,
		`items.find({"repo":"%s","path":{"$match":"*"},"name":{"$match":"*"}})`,
		`items.find({"repo":{"$ne":"%s"}}).sort({"$asc":["repo","path","name"]})`,
		`items.find({"$or":[{"$and":[{"repo":"%s","path":".","name":{"$match":"*"}}]}]}).include("name","repo","path","property")`,
		`items.find({"repo":{"$match":"%s"}})`,
	}
	for _, q := range queries {
		for _, caller := range []map[string]string{w.dana, w.danaRO} {
			ref := w.aql(t, 200, fmt.Sprintf(q, "no-such-repo"), caller)
			for _, key := range []string{"secret", "Secret-Local", "secret-cache", "parts-cache", "npmvirt-cache",
				"Gone-Local", "ghost-cache", "UPPER", strings.Repeat("x", 100)} {
				r := w.aql(t, 200, fmt.Sprintf(q, key), caller)
				if !bytes.Equal(r.body, ref.body) || !sameHeaders(r.hdr, ref.hdr) {
					t.Errorf("%s: %s; a missing repository: %s", fmt.Sprintf(q, firstN(key, 20)), r.body, ref.body)
				}
			}
		}
	}

	// A hidden and a missing repository cost the same lookups of a name, and no definition.
	repos := w.n.app.Repos
	defer repos.SetTTL(time.Hour)()
	repos.Forget()
	w.aql(t, 200, `items.find({"repo":"no-such-repo"})`, w.dana)
	before := repos.Loads()
	probes := func(key string) int64 {
		p := repos.Probes()
		w.aql(t, 200, `items.find({"$or":[{"$and":[{"repo":"`+key+`"}]},{"$and":[{"repo":"`+key+`","name":"x"}]}]})`, w.dana)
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

// TestArtifactoryAQLDeadline: artifactory.aql.timeout bounds the whole request, not each statement only: a sorted
// query with a deep offset over many files answers 400 "query too expensive" once it is spent, in about that time.
func TestArtifactoryAQLDeadline(t *testing.T) {
	w := newFilesWorld(t, func(c *config.Config) { c.Artifactory.AQL.Timeout = 100 * time.Millisecond })
	mustDo(t, 201, "PUT", w.url+"/generic/files/seed.bin", "seed", admin)
	if _, err := w.n.app.Pool.Exec(context.Background(), `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT a.repository_id, 'bulk/' || g || '/f-' || md5(g::text), a.blob_digest, g % 977
		FROM artifacts a, generate_series(1, 400000) g WHERE a.path = 'seed.bin'`); err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	r := w.aql(t, 400, `items.find({"repo":"files"}).sort({"$desc":["size","name"]}).offset(90000).limit(10000)`, w.danaRO)
	if m := jfrogError(t, r); !strings.Contains(m, "query too expensive") || !strings.Contains(m, "artifactory.aql.timeout") {
		t.Errorf("past the deadline = %s", m)
	}
	if d := time.Since(start); d > 5*time.Second {
		t.Errorf("the request took %s, with a timeout of 100ms", d)
	}
	// A narrow query still answers.
	if got := w.search(t, `items.find({"repo":"files","path":".","name":"seed.bin"})`, w.danaRO).items(); got != "files:./seed.bin" {
		t.Errorf("a narrow query = %s", got)
	}
}

// TestArtifactoryAQLVirtual: a virtual repository selects its members' files, those the caller may read, named by
// each member's key; a member hidden from the caller answers as if the virtual repository did not have it.
func TestArtifactoryAQLVirtual(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)
	// gv has files and secret, which dana may not read; gv2 has files only.
	createRepo(t, w.url, `{"name":"gv2","format":"generic","kind":"virtual","virtual":{"members":["files"]}}`)
	mustDo(t, 201, "POST", w.url+"/api/v1/permissions", `{"name":"dana-gv2","repositories":["gv2"],
		"grants":[{"user":"dana","actions":["read"]}]}`, admin)
	for query, want := range map[string]string{
		`items.find({"repo":"gv","name":"top.txt"})`:                  "files:./top.txt",
		`items.find({"repo":"gv","path":{"$match":"*"}})`:             "files:a/b/two.txt files:a/one.txt files:./top.txt",
		`items.find({"repo":{"$match":"gv*"},"name":{"$match":"*"}})`: "files:a/b/two.txt files:a/one.txt files:./top.txt",
		`items.find({"repo":"npmvirt"})`:                              "npmloc:pkg/-/pkg-1.0.0.tgz",
		`items.find({"repo":"libs-virt"})`:                            "",
		`items.find({"repo":{"$ne":"gv"},"name":"top.txt"})`:          "files:./top.txt",
	} {
		if got := w.search(t, query, w.dana).items(); got != want {
			t.Errorf("%s = %q, want %q", query, got, want)
		}
	}
	// The admin reads secret through gv.
	if got := w.search(t, `items.find({"repo":"gv","name":"s.bin"})`, admin).items(); got != "secret:./s.bin" {
		t.Errorf("gv as the admin = %s", got)
	}
	// A member hidden from dana: gv answers as gv2, which never had it, byte for byte, after the same lookups.
	for _, q := range []string{`items.find({"repo":"%s"})`, `items.find({"repo":"%s","name":"s.bin"})`,
		`items.find({"repo":{"$match":"%s"}}).include("*","property")`} {
		h, m := w.aql(t, 200, fmt.Sprintf(q, "gv"), w.dana), w.aql(t, 200, fmt.Sprintf(q, "gv2"), w.dana)
		if !bytes.Equal(h.body, m.body) {
			t.Errorf("%s: gv = %s; gv2 = %s", q, h.body, m.body)
		}
	}
	repos := w.n.app.Repos
	defer repos.SetTTL(time.Hour)()
	w.aql(t, 200, `items.find({"repo":"gv"})`, w.dana)
	for range 3 {
		p := repos.Probes()
		w.aql(t, 200, `items.find({"repo":"gv"})`, w.dana)
		hp := repos.Probes() - p
		p = repos.Probes()
		w.aql(t, 200, `items.find({"repo":"gv2"})`, w.dana)
		if mp := repos.Probes() - p; hp != mp {
			t.Errorf("gv took %d lookups of a name, gv2 %d", hp, mp)
		}
	}
}

// TestArtifactoryAQLHiddenInnerVirtual: a virtual member of a virtual repository that the caller may not read adds
// nothing, even members the caller could read on their own: vouter answers as vouter2, which never had vinner.
func TestArtifactoryAQLHiddenInnerVirtual(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)
	mustDo(t, 201, "PUT", w.url+"/generic/pubfiles/p.bin", "public", admin)
	createRepo(t, w.url, `{"name":"vinner","format":"generic","kind":"virtual","virtual":{"members":["pubfiles"]}}`)
	createRepo(t, w.url, `{"name":"vouter","format":"generic","kind":"virtual","virtual":{"members":["vinner","files"]}}`)
	createRepo(t, w.url, `{"name":"vouter2","format":"generic","kind":"virtual","virtual":{"members":["files"]}}`)
	mustDo(t, 201, "POST", w.url+"/api/v1/permissions", `{"name":"dana-vouter","repositories":["vouter","vouter2"],
		"grants":[{"user":"dana","actions":["read"]}]}`, admin)
	if got := w.search(t, `items.find({"repo":"vouter","name":"p.bin"})`, w.dana).items(); got != "" {
		t.Errorf("p.bin through a hidden inner virtual = %s", got)
	}
	if got := w.search(t, `items.find({"repo":"vouter","name":"p.bin"})`, admin).items(); got != "pubfiles:./p.bin" {
		t.Errorf("p.bin through vouter as the admin = %s", got)
	}
	for _, q := range []string{`items.find({"repo":"%s"})`, `items.find({"repo":{"$match":"%s"}})`} {
		h, m := w.aql(t, 200, fmt.Sprintf(q, "vouter"), w.dana), w.aql(t, 200, fmt.Sprintf(q, "vouter2"), w.dana)
		if !bytes.Equal(h.body, m.body) {
			t.Errorf("%s: vouter = %s; vouter2 = %s", q, h.body, m.body)
		}
	}
}

// TestArtifactoryAQLSortedSlack: a sorted query holds its window in memory, so it reads at most 10,000 rows the
// caller may not see past offset+limit; past them the result is trimmed, with the notification, not scanned on.
func TestArtifactoryAQLSortedSlack(t *testing.T) {
	w := newFilesWorld(t)
	aqlFiles(t, w)
	// 10,020 files dana may not see, more than offset+limit+1+10,000, (parts/priv), named before pub/x.bin, the one dana may.
	if _, err := w.n.app.Pool.Exec(context.Background(), `INSERT INTO artifacts (repository_id, path, blob_digest, size)
		SELECT a.repository_id, 'priv/a-' || lpad(g::text, 6, '0'), a.blob_digest, 1
		FROM artifacts a, generate_series(1, 10020) g WHERE a.path = 'priv/y.bin'`); err != nil {
		t.Fatal(err)
	}
	sorted := w.search(t, `items.find({"repo":"parts"}).sort({"$asc":["name"]}).limit(10)`, w.dana)
	if got := sorted.items(); got != "" || sorted.Range.Notification == "" {
		t.Errorf("sorted past the slack = %q, notification %q", got, sorted.Range.Notification)
	}
	// Unsorted, the larger slack reaches it.
	if got := w.search(t, `items.find({"repo":"parts"}).limit(10)`, w.dana).items(); got != "parts:pub/x.bin" {
		t.Errorf("unsorted = %s", got)
	}
}
