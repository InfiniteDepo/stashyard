// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"log/slog"
	"maps"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
)

// artifactoryOn turns on the Artifactory-compatible API (ADR 0020).
func artifactoryOn(aliases map[string]string) func(*config.Config) {
	return func(c *config.Config) {
		c.Server.PublicURL = "https://registry.example.org"
		c.Artifactory.Enabled = true
		c.Artifactory.Aliases = aliases
		// Tests send requests far faster than a client would; TestArtifactoryRateLimit sets its own limits.
		c.Artifactory.Rate = config.ArtifactoryRate{PerSecond: 1000000, Burst: 1000000}
		c.Artifactory.Search.Rate = c.Artifactory.Rate
	}
}

// artifactoryNode prepares repositories with setup on a node with the API off, then starts a node with it on, on the
// same database and storage: aliases must name existing repositories at startup.
func artifactoryNode(t *testing.T, aliases map[string]string, setup func(url string)) *node {
	t.Helper()
	off := cluster(t, 1)[0]
	setup(off.url)
	return clusterWith(t, 1, func(c *config.Config) {
		c.Node.ID = "node-artifactory"
		c.Database.URL = off.app.Config.Database.URL
		c.Storage.Filesystem.Path = off.app.Config.Storage.Filesystem.Path
		artifactoryOn(aliases)(c)
	})[0]
}

// jfrogError decodes Artifactory's error shape, failing unless it is exactly one error with the response's status.
func jfrogError(t *testing.T, r resp) string {
	t.Helper()
	var body struct {
		Errors []struct {
			Status  int
			Message string
		}
	}
	if err := json.Unmarshal(r.body, &body); err != nil || len(body.Errors) != 1 || body.Errors[0].Status != r.code ||
		r.hdr.Get("Content-Type") != "application/json" {
		t.Fatalf("not an Artifactory error: %d %s %v", r.code, r.body, r.hdr)
	}
	return body.Errors[0].Message
}

// TestArtifactoryGateOff: with artifactory.enabled off (the default), nothing under /artifactory is routed: every
// path and method answers exactly what a path no route matches answers.
func TestArtifactoryGateOff(t *testing.T) {
	n := cluster(t, 1)[0]
	createRepo(t, n.url, `{"name":"libs","format":"generic","kind":"local","anonymousRead":true}`)
	mustDo(t, 201, "PUT", n.url+"/generic/libs/a.txt", "content", admin)
	for _, c := range []struct{ method, path string }{
		{"GET", ""}, {"GET", "/"}, {"GET", "/api/system/ping"}, {"HEAD", "/api/system/ping"},
		{"GET", "/api/system/version"}, {"GET", "/api/v1/uploads/config"}, {"GET", "/api/repositories"},
		{"GET", "/api/repositories/libs"}, {"POST", "/api/search/aql"}, {"GET", "/api/storage/libs/a.txt"},
		{"GET", "/libs/a.txt"}, {"PUT", "/libs/b.txt"}, {"DELETE", "/libs/a.txt"}, {"GET", "/api/system/usage"},
		{"GET", "/api/storage/libs?list&deep=1"}, {"PUT", "/api/storage/libs/a.txt?properties=k=v"},
		{"DELETE", "/api/storage/libs/a.txt?properties=k"}, {"PUT", "/api/build"},
	} {
		for _, hdr := range []map[string]string{nil, admin, {"X-JFrog-Art-Api": token}} {
			body := strings.NewReader("")
			if c.method == "POST" {
				body = strings.NewReader(`items.find({"repo":"libs"})`)
			}
			got := do(t, c.method, n.url+"/artifactory"+c.path, body, hdr)
			want := do(t, c.method, n.url+"/not-routed-here"+c.path, nil, hdr)
			if got.code != http.StatusNotFound || got.code != want.code || string(got.body) != string(want.body) ||
				got.hdr.Get("Content-Type") != want.hdr.Get("Content-Type") {
				t.Errorf("%s /artifactory%s: %d %q %v, want the generic %d %q", c.method, c.path, got.code, got.body,
					got.hdr, want.code, want.body)
			}
		}
	}
	if r := do(t, "GET", n.url+"/generic/libs/a.txt", nil, nil); r.code != 200 {
		t.Errorf("the native path = %d", r.code)
	}
}

func TestArtifactoryRequiresPublicURL(t *testing.T) {
	cfg := config.Default()
	cfg.Artifactory.Enabled = true
	if err := cfg.Validate(); err == nil || !strings.Contains(err.Error(), "server.publicURL") {
		t.Fatalf("validate = %v, want server.publicURL named", err)
	}
}

// TestArtifactorySystem covers ping, version and uploads/config, with the contract shapes of JFrog's docs and
// jfrog-client-go.
func TestArtifactorySystem(t *testing.T) {
	n := clusterWith(t, 1, artifactoryOn(nil))[0]
	base := n.url + "/artifactory"
	for _, hdr := range []map[string]string{nil, admin} {
		r := mustDo(t, 200, "GET", base+"/api/system/ping", "", hdr)
		if string(r.body) != "OK" || r.hdr.Get("Content-Type") != "text/plain" {
			t.Errorf("ping = %q %v", r.body, r.hdr)
		}
	}
	mustDo(t, 200, "HEAD", base+"/api/system/ping", "", nil)
	// Credentials are checked even where none are needed, so a client learns its key is wrong.
	r := mustDo(t, 401, "GET", base+"/api/system/ping", "", bearerOf("sy_not-a-real-key"))
	if jfrogError(t, r) == "" || r.hdr.Get("WWW-Authenticate") == "" {
		t.Errorf("bad key: %s %v", r.body, r.hdr)
	}
	mustDo(t, 405, "POST", base+"/api/system/ping", "x", nil)

	var v map[string]any
	if err := json.Unmarshal(mustDo(t, 200, "GET", base+"/api/system/version", "", nil).body, &v); err != nil {
		t.Fatal(err)
	}
	if v["version"] != "7.90.0" || !strings.HasPrefix(fmt.Sprint(v["revision"]), "stashyard-") ||
		fmt.Sprint(v["addons"]) != "[]" || v["license"] != "" || len(v) != 4 {
		t.Errorf("version = %v", v)
	}
	if r := mustDo(t, 200, "GET", base+"/api/v1/uploads/config", "", admin); strings.TrimSpace(string(r.body)) != `{"supported":false}` {
		t.Errorf("uploads/config = %s", r.body)
	}
	// Not served (yet, or ever): one answer, whatever the path names.
	for _, p := range []string{"/api/system/usage", "/api/security/apiKey", "/api/search/quick", "/api/search/artifacts", "/api", "", "/"} {
		r := mustDo(t, 404, "GET", base+p, "", admin)
		if msg := jfrogError(t, r); msg != "not found: no such resource" {
			t.Errorf("%s: %q", p, msg)
		}
	}
	// Files of a repository that does not exist: the answer for a missing repository.
	if r := mustDo(t, 404, "GET", base+"/libs/a.txt", "", admin); jfrogError(t, r) != "repository not found" {
		t.Errorf("/libs/a.txt: %s", r.body)
	}
}

// artifactoryWorld is a server with the API on, and repositories, users and keys for the tests below.
type artifactoryWorld struct {
	node   *node
	url    string
	dana   string // a key of dana, who may read pub, mixed, and the remote mirror
	danaPW map[string]string
	danaRO string // dana's read-only key limited to pub
}

func newArtifactoryWorld(t *testing.T) *artifactoryWorld {
	t.Helper()
	n := artifactoryNode(t, map[string]string{
		"Libs-Release-Local": "pub", "Secret-Local": "secret", "mirror-alias": "mirror", "Gone-Local": "gone",
	}, func(off string) { setupArtifactoryRepos(t, off) })
	u := n.url
	sess := login(t, u, "dana", userPW)
	var key, ro struct{ Secret string }
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"ci"}`, cookieHdr(sess, true)).json(t, &key)
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"ro","readOnly":true,"repositories":["pub"]}`,
		cookieHdr(sess, true)).json(t, &ro)
	return &artifactoryWorld{node: n, url: u, dana: key.Secret, danaRO: ro.Secret,
		danaPW: map[string]string{"Authorization": "Basic " + basic("dana", userPW)}}
}

func setupArtifactoryRepos(t *testing.T, u string) {
	t.Helper()
	createRepo(t, u, `{"name":"pub","format":"maven","kind":"local","description":"Releases"}`)
	createRepo(t, u, `{"name":"secret","format":"generic","kind":"local"}`)
	createRepo(t, u, `{"name":"mirror","format":"npm","kind":"remote","description":"npm mirror",
		"remote":{"url":"https://npm.example.org/registry?token=abc","username":"u","password":"pw"}}`)
	createRepo(t, u, `{"name":"hidden-mirror","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`)
	createRepo(t, u, `{"name":"debs","format":"apt","kind":"local","anonymousRead":true}`)
	createRepo(t, u, `{"name":"mixed","format":"maven","kind":"virtual","virtual":{"members":["pub"],"defaultDeploy":"pub"}}`)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"dana","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"dana-read","repositories":["pub","mixed","mirror"],
		"grants":[{"user":"dana","actions":["read"]}]}`, admin)
}

type repoItem struct {
	Key, Type, Description, URL, PackageType string
}

func (w *artifactoryWorld) list(t *testing.T, query string, hdr map[string]string) []repoItem {
	t.Helper()
	var out []repoItem
	r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories"+query, "", hdr)
	if err := json.Unmarshal(r.body, &out); err != nil {
		t.Fatalf("list %s: %s", query, r.body)
	}
	return out
}

func keys(items []repoItem) []string {
	var out []string
	for _, it := range items {
		out = append(out, it.Key)
	}
	return out
}

func TestArtifactoryRepositories(t *testing.T) {
	w := newArtifactoryWorld(t)
	all := w.list(t, "", admin)
	if want := []string{"debs", "hidden-mirror", "mirror", "mixed", "pub", "secret"}; !slices.Equal(keys(all), want) {
		t.Fatalf("admin list = %v, want %v", keys(all), want)
	}
	// The contract shape (JFrog's "Get Repositories" example): key, type in capitals, description, the repository's
	// own URL, and a capitalised package type.
	if all[4] != (repoItem{Key: "pub", Type: "LOCAL", Description: "Releases",
		URL: "https://registry.example.org/artifactory/pub", PackageType: "Maven"}) {
		t.Errorf("pub = %+v", all[4])
	}
	if all[0].PackageType != "Debian" || all[2].Type != "REMOTE" || all[3].Type != "VIRTUAL" {
		t.Errorf("list = %+v", all)
	}
	raw := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories?type=local&packageType=maven", "", admin)
	var fields []map[string]any
	if err := json.Unmarshal(raw.body, &fields); err != nil || len(fields) != 1 ||
		!slices.Equal(slices.Sorted(maps.Keys(fields[0])), []string{"description", "key", "packageType", "type", "url"}) {
		t.Errorf("fields = %s", raw.body)
	}

	// Read permission filters the list: dana reads pub, mixed and mirror, and anyone reads debs.
	if got := keys(w.list(t, "", bearerOf(w.dana))); !slices.Equal(got, []string{"debs", "mirror", "mixed", "pub"}) {
		t.Errorf("dana's list = %v", got)
	}
	if got := keys(w.list(t, "", nil)); !slices.Equal(got, []string{"debs"}) {
		t.Errorf("anonymous list = %v", got)
	}
	// A key limited to pub sees nothing else, whatever its owner may read.
	if got := keys(w.list(t, "", bearerOf(w.danaRO))); !slices.Equal(got, []string{"pub"}) {
		t.Errorf("scoped key's list = %v", got)
	}
	// Filters, case-insensitive; Maven repositories are also gradle ones; Artifactory's other types match nothing.
	for q, want := range map[string][]string{
		"?type=REMOTE":                    {"hidden-mirror", "mirror"},
		"?packageType=gradle":             {"mixed", "pub"},
		"?packageType=debian":             {"debs"},
		"?type=virtual&packageType=Maven": {"mixed"},
		"?type=federated":                 nil,
		"?limit=2":                        {"debs", "hidden-mirror"},
		"?limit=2&offset=4":               {"pub", "secret"},
	} {
		if got := keys(w.list(t, q, admin)); !slices.Equal(got, want) {
			t.Errorf("%s = %v, want %v", q, got, want)
		}
	}
	r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories?limit=2&offset=1", "", admin)
	if r.hdr.Get("X-Total-Count") != "6" || r.hdr.Get("X-Result-Offset") != "1" || r.hdr.Get("X-Result-Limit") != "2" {
		t.Errorf("paging headers = %v", r.hdr)
	}
	for _, q := range []string{"?offset=1", "?limit=0", "?limit=1001", "?limit=x", "?limit=1&offset=-1"} {
		if msg := jfrogError(t, mustDo(t, 400, "GET", w.url+"/artifactory/api/repositories"+q, "", admin)); msg == "" {
			t.Errorf("%s: no message", q)
		}
	}

	// Configurations, under the key used, without credentials.
	get := func(key string, hdr map[string]string) (map[string]any, resp) {
		r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/"+key, "", hdr)
		var c map[string]any
		if err := json.Unmarshal(r.body, &c); err != nil {
			t.Fatal(err)
		}
		return c, r
	}
	c, r := get("pub", admin)
	if fmt.Sprint(c) != "map[description:Releases key:pub packageType:maven rclass:local]" ||
		r.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.repositories.LocalRepositoryConfiguration+json" {
		t.Errorf("pub = %v %v", c, r.hdr)
	}
	c, r = get("mirror", bearerOf(w.dana))
	if fmt.Sprint(c) != "map[description:npm mirror key:mirror packageType:npm rclass:remote url:https://npm.example.org/registry]" ||
		strings.Contains(string(r.body), "pass") || strings.Contains(string(r.body), "abc") ||
		r.hdr.Get("Content-Type") != "application/vnd.org.jfrog.artifactory.repositories.RemoteRepositoryConfiguration+json" {
		t.Errorf("mirror = %s %v", r.body, r.hdr)
	}
	c, _ = get("mixed", bearerOf(w.dana))
	if fmt.Sprint(c) != "map[defaultDeploymentRepo:pub description: key:mixed packageType:maven rclass:virtual repositories:[pub]]" {
		t.Errorf("mixed = %v", c)
	}
	// An alias and a remote's cache name answer under the key used.
	if c, _ := get("Libs-Release-Local", bearerOf(w.dana)); c["key"] != "Libs-Release-Local" || c["rclass"] != "local" {
		t.Errorf("alias = %v", c)
	}
	if c, _ := get("mirror-cache", bearerOf(w.dana)); c["key"] != "mirror-cache" || c["rclass"] != "remote" {
		t.Errorf("cache = %v", c)
	}
	if c, _ := get("debs", nil); c["packageType"] != "debian" {
		t.Errorf("debs = %v", c)
	}
	mustDo(t, 405, "DELETE", w.url+"/artifactory/api/repositories/pub", "", admin)
	mustDo(t, 404, "GET", w.url+"/artifactory/api/repositories/pub%2Fx", "", admin)
}

// TestArtifactoryHiddenEqualsMissing is the leak test: a repository the caller may not read answers byte for byte
// like one that does not exist, by name, by alias and by <remote>-cache name, to anonymous callers (401), to users
// (404) and to keys limited to other repositories (404).
func TestArtifactoryHiddenEqualsMissing(t *testing.T) {
	w := newArtifactoryWorld(t)
	callers := map[string]map[string]string{
		"anonymous": nil, "dana": bearerOf(w.dana), "dana by password": w.danaPW, "scoped key": bearerOf(w.danaRO),
		"X-JFrog-Art-Api": {"X-JFrog-Art-Api": w.dana},
	}
	// Each hidden key, and keys that name nothing (a missing name, alias and cache, the cache name of a repository
	// that is no remote, an invalid name).
	hidden := []string{"secret", "Secret-Local", "hidden-mirror", "hidden-mirror-cache"}
	missing := []string{"no-such-repo", "No-Such-Local", "Gone-Local", "no-such-mirror", "ghost-cache", "secret-cache",
		"pub-cache", "mixed-cache", "UPPER", strings.Repeat("x", 4000), strings.Repeat("y", 4000) + "-cache"}
	for name, hdr := range callers {
		ref := do(t, "GET", w.url+"/artifactory/api/repositories/no-such-repo", nil, hdr)
		want := http.StatusNotFound
		if hdr == nil {
			want = http.StatusUnauthorized
		}
		if ref.code != want || jfrogError(t, ref) == "" {
			t.Fatalf("%s: missing = %d %s", name, ref.code, ref.body)
		}
		for _, key := range append(hidden, missing...) {
			got := do(t, "GET", w.url+"/artifactory/api/repositories/"+key, nil, hdr)
			if got.code != ref.code || string(got.body) != string(ref.body) || !sameHeaders(got.hdr, ref.hdr) {
				t.Errorf("%s, %s: %d %s %v; a missing repository: %d %s %v", name, key, got.code, got.body, got.hdr,
					ref.code, ref.body, ref.hdr)
			}
		}
	}
	// The scoped key also sees dana's other repositories as missing; dana's own key reads them.
	for _, key := range []string{"mixed", "mirror", "mirror-cache", "mirror-alias"} {
		ref := do(t, "GET", w.url+"/artifactory/api/repositories/no-such-repo", nil, bearerOf(w.danaRO))
		got := do(t, "GET", w.url+"/artifactory/api/repositories/"+key, nil, bearerOf(w.danaRO))
		if got.code != 404 || string(got.body) != string(ref.body) {
			t.Errorf("scoped key, %s: %d %s", key, got.code, got.body)
		}
		mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/"+key, "", bearerOf(w.dana))
	}
	// HEAD too: the same status and headers.
	for name, hdr := range callers {
		ref := do(t, "HEAD", w.url+"/artifactory/api/repositories/no-such-repo", nil, hdr)
		for _, key := range append(hidden, missing...) {
			got := do(t, "HEAD", w.url+"/artifactory/api/repositories/"+key, nil, hdr)
			if got.code != ref.code || len(got.body) != 0 || !sameHeaders(got.hdr, ref.hdr) {
				t.Errorf("HEAD %s, %s: %d %v; a missing repository: %d %v", name, key, got.code, got.hdr, ref.code, ref.hdr)
			}
		}
	}
	// The admin reads the hidden ones: they exist.
	for _, key := range hidden {
		mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/"+key, "", admin)
	}

	// A hidden and a missing name cost the same database reads: no definition (the repository store reads every
	// definition with its set of names), and one lookup of a name per name the key could stand for (the store makes
	// it for a valid name outside its set, which another node may have just created; the API makes the same for a
	// repository it hides). So how long an answer takes does not tell them apart.
	repos := w.node.app.Repos
	// The store's set of names and cached definitions must not expire in the middle of the measurement.
	defer repos.SetTTL(time.Hour)()
	repos.Forget()
	do(t, "GET", w.url+"/artifactory/api/repositories/no-such-repo", nil, bearerOf(w.dana)) // reads the set again
	before := repos.Loads()
	probes := func(key string) int64 {
		p := repos.Probes()
		do(t, "GET", w.url+"/artifactory/api/repositories/"+key, nil, bearerOf(w.dana))
		return repos.Probes() - p
	}
	for range 3 {
		for hiddenKey, missingKey := range map[string]string{"secret": "no-such-repo", "Secret-Local": "Gone-Local",
			"hidden-mirror": "no-such-mirror", "hidden-mirror-cache": "ghost-cache", "secret-cache": "ghost-cache",
			"pub-cache": "ghost-cache", "mixed-cache": "ghost-cache"} {
			if h, m := probes(hiddenKey), probes(missingKey); h != m || h == 0 {
				t.Errorf("%s took %d lookups of a name, %s %d: want the same, at least one", hiddenKey, h, missingKey, m)
			}
		}
		for _, key := range append(hidden, missing...) {
			do(t, "GET", w.url+"/artifactory/api/repositories/"+key, nil, bearerOf(w.dana))
		}
	}
	if n := repos.Loads() - before; n != 0 {
		t.Errorf("looking up names seen before read %d definitions, want none", n)
	}
	// Probing names keeps nothing: the store holds the names of the repositories, and no more.
	nameLoads := repos.NameLoads()
	for i := range 200 {
		do(t, "GET", w.url+"/artifactory/api/repositories/"+fmt.Sprintf("probe-%d-%s", i, strings.Repeat("z", 50)), nil, bearerOf(w.dana))
		do(t, "GET", w.url+"/api/v1/repositories/"+fmt.Sprintf("probe-%d", i), nil, bearerOf(w.dana))
	}
	if n, nl := repos.Loads()-before, repos.NameLoads()-nameLoads; n != 0 || nl != 0 {
		t.Errorf("probing 400 missing names read %d definitions and %d name sets, want none", n, nl)
	}

	// Names of hidden repositories do not show through the ones the caller may read: a virtual's members and
	// default deployment repository, and a remote's upstream when it is a repository of this server.
	createRepo(t, w.url, `{"name":"pub-files","format":"generic","kind":"local"}`)
	createRepo(t, w.url, `{"name":"vv","format":"generic","kind":"virtual","virtual":{"members":["secret","pub-files"],"defaultDeploy":"secret"}}`)
	for name, upstream := range map[string]string{
		"self-alias":  "https://registry.example.org/artifactory/Secret-Local/",
		"self-name":   "https://registry.example.org/artifactory/secret/",
		"self-cache":  "https://registry.example.org/artifactory/hidden-mirror-cache/",
		"self-native": "https://registry.example.org/npm/hidden-mirror/",
		"self-ok":     "https://registry.example.org/artifactory/Libs-Release-Local/",
	} {
		createRepo(t, w.url, `{"name":"`+name+`","format":"npm","kind":"remote","remote":{"url":"`+upstream+`"}}`)
	}
	mustDo(t, 201, "POST", w.url+"/api/v1/permissions", `{"name":"dana-more","repositories":["vv","pub-files","self-*"],
		"grants":[{"user":"dana","actions":["read"]}]}`, admin)
	r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/vv", "", bearerOf(w.dana))
	if strings.Contains(string(r.body), "secret") || !strings.Contains(string(r.body), `"repositories":["pub-files"]`) ||
		strings.Contains(string(r.body), "defaultDeploymentRepo") {
		t.Errorf("vv as dana = %s, want only pub-files, and no default deployment repository", r.body)
	}
	r = mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/vv", "", admin)
	if !strings.Contains(string(r.body), `"repositories":["secret","pub-files"]`) ||
		!strings.Contains(string(r.body), `"defaultDeploymentRepo":"secret"`) {
		t.Errorf("vv as the admin = %s", r.body)
	}
	for _, name := range []string{"self-alias", "self-name", "self-cache", "self-native"} {
		r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/"+name, "", bearerOf(w.dana))
		if strings.Contains(string(r.body), `"url"`) || strings.Contains(string(r.body), "ecret") ||
			strings.Contains(string(r.body), "hidden") {
			t.Errorf("%s as dana = %s, want no upstream URL", name, r.body)
		}
		if r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/"+name, "", admin); !strings.Contains(string(r.body), `"url"`) {
			t.Errorf("%s as the admin = %s, want its upstream URL", name, r.body)
		}
	}
	if r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories/self-ok", "", bearerOf(w.dana)); !strings.Contains(string(r.body),
		`"url":"https://registry.example.org/artifactory/Libs-Release-Local/"`) {
		t.Errorf("self-ok as dana = %s, want its upstream, a repository dana reads", r.body)
	}
	if r := mustDo(t, 200, "GET", w.url+"/artifactory/api/repositories", "", bearerOf(w.dana)); strings.Contains(string(r.body), "secret") {
		t.Errorf("dana's list names a hidden repository: %s", r.body)
	}
}

// sameHeaders compares response headers, but for the date.
func sameHeaders(a, b http.Header) bool {
	a, b = a.Clone(), b.Clone()
	a.Del("Date")
	b.Del("Date")
	return fmt.Sprint(a) == fmt.Sprint(b)
}

// TestArtifactoryCredentials covers the authentication adapter (ADR 0020, "Authentication mapping").
func TestArtifactoryCredentials(t *testing.T) {
	w := newArtifactoryWorld(t)
	get := func(want int, hdr map[string]string) resp {
		t.Helper()
		return mustDo(t, want, "GET", w.url+"/artifactory/api/repositories/pub", "", hdr)
	}
	basicKey := map[string]string{"Authorization": "Basic " + basic("anyone", w.dana)}
	for name, hdr := range map[string]map[string]string{
		"bearer key": bearerOf(w.dana), "bare key": {"Authorization": w.dana}, "basic with a key": basicKey,
		"basic with a password": w.danaPW, "X-JFrog-Art-Api": {"X-JFrog-Art-Api": w.dana},
		// Authorization wins over X-JFrog-Art-Api, as in Artifactory.
		"both headers": {"Authorization": "Bearer " + w.dana, "X-JFrog-Art-Api": "sy_not-a-real-key"},
	} {
		t.Run(name, func(t *testing.T) { get(200, hdr) })
	}
	jwt := "eyJhbGciOiJSUzI1NiJ9." + base64.RawURLEncoding.EncodeToString([]byte(`{"sub":"owner@example.com"}`)) + ".c2ln"
	for name, hdr := range map[string]map[string]string{
		"password in X-JFrog-Art-Api": {"X-JFrog-Art-Api": userPW},
		"JFrog API key":               {"X-JFrog-Art-Api": "AKCp8placeholderplaceholder"},
		"JFrog API key as password":   {"Authorization": "Basic " + basic("dana", "AKCp8placeholderplaceholder")},
		"JFrog access token":          bearerOf(jwt),
		"replication key":             bearerOf("syr_placeholder"),
		"SCIM token":                  bearerOf("syscim_placeholder"),
		"wrong password":              {"Authorization": "Basic " + basic("dana", "wrong")},
	} {
		t.Run(name, func(t *testing.T) {
			r := get(401, hdr)
			msg := jfrogError(t, r)
			if strings.HasPrefix(name, "JFrog") && !strings.Contains(msg, "create a Stashyard API key") {
				t.Errorf("message %q lacks the hint", msg)
			}
			if name == "password in X-JFrog-Art-Api" && !strings.Contains(msg, "X-JFrog-Art-Api takes a Stashyard API key") {
				t.Errorf("message %q does not say the header takes keys only", msg)
			}
			if r.hdr.Get("WWW-Authenticate") == "" {
				t.Error("no WWW-Authenticate")
			}
		})
	}
	// The portal's session cookie is ignored here: with it alone, the caller is anonymous.
	sess := login(t, w.url, "dana", userPW)
	get(401, cookieHdr(sess, true))
	mustDo(t, 200, "GET", w.url+"/api/v1/repositories/pub", "", cookieHdr(sess, false)) // and still works elsewhere
}

// TestArtifactoryNames: aliases and <remote>-cache names are checked against the repositories at startup, and new
// repositories are refused names that would clash while the API is on.
func TestArtifactoryNames(t *testing.T) {
	n := cluster(t, 1)[0]
	createRepo(t, n.url, `{"name":"mirror","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`)
	createRepo(t, n.url, `{"name":"mirror-cache","format":"generic","kind":"local"}`)
	createRepo(t, n.url, `{"name":"libs","format":"generic","kind":"local"}`)
	createRepo(t, n.url, `{"name":"api","format":"generic","kind":"local"}`) // made while the API is off
	var logs strings.Builder
	start := func(aliases map[string]string) error {
		cfg := n.app.Config
		cfg.Node.ID = "node-z"
		artifactoryOn(aliases)(&cfg)
		logs.Reset()
		a, err := app.New(context.Background(), cfg, slog.New(slog.NewTextHandler(&logs, nil)))
		if err == nil {
			a.Close()
		}
		return err
	}
	err := start(map[string]string{"Gone": "nothing-here", "libs": "mirror", "other-cache": "libs"})
	for _, want := range []string{"libs is also the name of a repository",
		"repository mirror-cache clashes with the cache of remote repository mirror",
		"repository api cannot be served by the Artifactory-compatible API"} {
		if err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("startup error %v, want %q", err, want)
		}
	}
	if err != nil && strings.Contains(err.Error(), "Gone") {
		t.Errorf("startup error %v names the alias whose target is missing: that is only a warning", err)
	}
	mustDo(t, 204, "DELETE", n.url+"/api/v1/repositories/mirror-cache", "", admin)
	if err := start(nil); err == nil || !strings.Contains(err.Error(), "repository api cannot be served") {
		t.Errorf("startup with a repository called api = %v, want it refused", err)
	}
	mustDo(t, 204, "DELETE", n.url+"/api/v1/repositories/api", "", admin)
	if err := start(map[string]string{"mirror-cache": "libs"}); err == nil || !strings.Contains(err.Error(),
		"mirror-cache is the name of remote repository mirror's cache") {
		t.Errorf("startup with an alias taking a remote's cache name = %v, want it refused", err)
	}
	// An alias whose target is gone (deleted since, say) does not stop a node: it is logged, and answers like a
	// missing repository.
	if err := start(map[string]string{"Libs": "libs", "Gone": "nothing-here"}); err != nil {
		t.Fatalf("startup with an alias to a missing repository: %v", err)
	}
	if !strings.Contains(logs.String(), "alias=Gone repository=nothing-here") {
		t.Errorf("no warning about the alias to a missing repository in %s", logs.String())
	}

	on := artifactoryNode(t, map[string]string{"Libs-Local": "libs", "libs-local": "libs", "Gone-Local": "gone",
		"Doomed-Local": "doomed", "kit-cache": "libs"}, func(off string) {
		createRepo(t, off, `{"name":"libs","format":"generic","kind":"local"}`)
		createRepo(t, off, `{"name":"doomed","format":"generic","kind":"local"}`)
	})
	missing := do(t, "GET", on.url+"/artifactory/api/repositories/no-such-repo", nil, admin)
	if missing.code != 404 {
		t.Fatalf("a missing repository = %d", missing.code)
	}
	mustDo(t, 200, "GET", on.url+"/artifactory/api/repositories/Doomed-Local", "", admin)
	mustDo(t, 204, "DELETE", on.url+"/api/v1/repositories/doomed", "", admin)
	for _, key := range []string{"Gone-Local", "Doomed-Local"} {
		if r := do(t, "GET", on.url+"/artifactory/api/repositories/"+key, nil, admin); r.code != 404 ||
			string(r.body) != string(missing.body) {
			t.Errorf("%s, an alias to a missing repository = %d %s, want what a missing one answers", key, r.code, r.body)
		}
	}
	createRepo(t, on.url, `{"name":"proxy","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`)
	createRepo(t, on.url, `{"name":"tools-cache","format":"generic","kind":"local"}`)
	for body, want := range map[string]string{
		`{"name":"libs-local","format":"generic","kind":"local"}`:                                    "artifactory.aliases",
		`{"name":"api","format":"generic","kind":"local"}`:                                           "api is reserved",
		`{"name":"proxy-cache","format":"generic","kind":"local"}`:                                   "cache of remote repository proxy",
		`{"name":"tools","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`: "tools-cache",
		`{"name":"kit","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`:   "kit-cache, which is an alias",
	} {
		r := do(t, "POST", on.url+"/api/v1/repositories", strings.NewReader(body), admin)
		if r.code != 400 || !strings.Contains(string(r.body), want) {
			t.Errorf("create %s = %d %s, want 400 naming %q", body, r.code, r.body, want)
		}
	}
}

// While the API is on, repository creations that would conflict wait for each other: of a remote x and a repository
// x-cache created at the same moment, exactly one is created.
func TestArtifactoryNamesConcurrent(t *testing.T) {
	on := artifactoryNode(t, nil, func(string) {})
	for i := range 10 {
		bodies := []string{
			fmt.Sprintf(`{"name":"race%d","format":"npm","kind":"remote","remote":{"url":"https://npm.example.org"}}`, i),
			fmt.Sprintf(`{"name":"race%d-cache","format":"generic","kind":"local"}`, i),
		}
		codes := make(chan int, len(bodies))
		start := make(chan struct{})
		for _, b := range bodies {
			go func() {
				<-start
				codes <- do(t, "POST", on.url+"/api/v1/repositories", strings.NewReader(b), admin).code
			}()
		}
		close(start)
		got := []int{<-codes, <-codes}
		slices.Sort(got)
		if !slices.Equal(got, []int{201, 400}) {
			t.Errorf("round %d: %v, want one created and one refused", i, got)
		}
	}
}
