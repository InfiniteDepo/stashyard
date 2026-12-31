// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// run reads the fake Artifactory, plans against st, applies unless dryRun, and returns the printed plan.
func run(t *testing.T, art *fakeArtifactory, st *fakeStashyard, dryRun bool) (*Plan, string) {
	t.Helper()
	ctx := context.Background()
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(ctx, st, snap)
	if err != nil {
		t.Fatal(err)
	}
	if !dryRun {
		if err := p.Apply(ctx, st); err != nil {
			var out bytes.Buffer
			p.Print(&out, false)
			t.Fatalf("apply: %v\n%s", err, out.String())
		}
	}
	var out bytes.Buffer
	p.Print(&out, dryRun)
	return p, out.String()
}

func find(p *Plan, kind, name string) *Item {
	for _, it := range p.Items {
		if it.Kind == kind && it.Name == name {
			return it
		}
	}
	return nil
}

func wantLines(t *testing.T, out string, lines ...string) {
	t.Helper()
	for _, l := range lines {
		if !strings.Contains(out, l) {
			t.Errorf("output lacks %q:\n%s", l, out)
		}
	}
}

func noSecrets(t *testing.T, where, s string) {
	t.Helper()
	for _, secret := range testSecrets {
		if strings.Contains(s, secret) {
			t.Errorf("%s holds the secret %q", where, secret)
		}
	}
}

func TestDryRunPlansEveryKindAndChangesNothing(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	p, out := run(t, art, st, true)
	if len(st.writes) != 0 {
		t.Errorf("a dry run wrote: %v", st.writes)
	}
	noSecrets(t, "dry-run output", out)
	wantLines(t, out,
		// repositories of each kind, several formats
		"create     repository  libs-release-local: maven local",
		"create     repository  libs-snapshot-local: maven local",
		"create     repository  npm-local: npm local",
		"create     repository  docker-local (Artifactory: Docker-Local): docker local",
		"create     repository  maven-central: maven remote",
		"create     repository  npm-remote: npm remote",
		"create     repository  pypi-remote: pypi remote",
		"create     repository  libs-release: maven virtual",
		"create     repository  npm: npm virtual",
		"create     repository  all-npm: npm virtual",
		"unmapped   repository  fed-libs: federated repositories have no Stashyard equivalent",
		"unmapped   repository  release-bundles: releasebundles repositories have no Stashyard equivalent",
		`unmapped   repository  bower-remote: package type "bower" has no Stashyard format`,
		// users
		"unchanged  user        admin",
		"create     user        dana: local user without a password",
		"create     user        fran.example (Artifactory: Fran.Example)",
		"create     user        gale: local user without a password, disabled",
		"unmapped   user        anonymous",
		"unmapped   user        _internal: the name is not a valid Stashyard username",
		// groups
		"create     group       readers: 3 members",
		"create     group       developers: 2 members",
		"create     group       release-managers (Artifactory: Release Managers): 1 members",
		"create     group       ops: 0 members",
		// permission targets
		"create     permission  anything (Artifactory: Anything)",
		"create     permission  dev-deploy: 2 repositories, 0 builds, 2 grants",
		"create     permission  dev-deploy-builds (Artifactory: dev-deploy): 0 repositories, 1 builds, 1 grants",
		"create     permission  any-remote (Artifactory: Any Remote): 3 repositories",
		"create     permission  release-builds: 0 repositories, 1 builds, 1 grants",
		"unmapped   permission  Distribution only: nothing in it maps",
		// settings not imported
		"repository maven-central: username/password: remote credentials are not imported (value not shown)",
		"repository maven-central: hardFail: no Stashyard equivalent (Artifactory: true)",
		`repository libs-release-local: checksumPolicyType: no Stashyard equivalent (Artifactory: "server-generated-checksums")`,
		"repository libs-snapshot-local: maxUniqueSnapshots: no Stashyard equivalent (Artifactory: 5)",
		"repository Docker-Local: maxUniqueTags: no Stashyard equivalent (Artifactory: 10)",
		`repository npm-local: includesPattern: include patterns apply to remote repositories only`,
		`repository npm-remote: proxy: no Stashyard equivalent (Artifactory: "corp-proxy")`,
		"repository pypi-remote: url: credentials in the URL are not imported (value not shown)",
		`repository libs-release: repositories: member "npm-local" is a npm repository`,
		`repository libs-release: repositories: member "gone-local" is not imported`,
		`repository all-npm: defaultDeploymentRepo: "npm-remote" is not an imported local member`,
		"user ellis: realm: an Artifactory saml user",
		`user ellis: disableUIAccess: no Stashyard equivalent (Artifactory: true)`,
		"group readers: autoJoin:",
		"group Release Managers: adminPrivileges:",
		"group ops: realm: an Artifactory ldap group",
		"group ops: policyManager: no Stashyard equivalent (Artifactory: true)",
		"permission Anything: repo.actions.users: grants to anonymous are not imported",
		`permission dev-deploy: repo.repositories: repository "bower-remote" is not imported`,
		`permission dev-deploy: repo.exclude-patterns: permission targets have no exclude patterns`,
		`permission dev-deploy: repo.actions: action "managedXrayMeta" of developers has no Stashyard equivalent`,
		`permission dev-deploy: build: its build grants differ`,
		`permission Any Remote: repo.repositories: "ANY REMOTE" is expanded`,
		`permission release-builds: build.actions.users: user "ghost" is not imported`,
		`permission Distribution only: releaseBundle: release bundles have no Stashyard equivalent`,
		"Dry run: nothing was changed.",
	)
	// Settings at Artifactory's defaults are not reported.
	for _, quiet := range []string{"storeArtifactsLocally", "contentSynchronisation", "pyPIRegistryUrl", "propertySets",
		"repoLayoutRef", "socketTimeoutMillis", "virtualRetrievalCachePeriodSecs", "lastLoggedIn"} {
		if strings.Contains(out, quiet) {
			t.Errorf("a default setting is reported: %s\n%s", quiet, out)
		}
	}
	if n := p.Count(); n[Failed] != 0 || n[Update] != 0 {
		t.Errorf("counts %v", n)
	}
}

func TestApplyCreatesEverythingAndRerunIsNoOp(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	_, out := run(t, art, st, false)
	noSecrets(t, "apply output", out)
	noSecrets(t, "requests to Stashyard", strings.Join(st.bodies, "\n"))
	wantLines(t, out, "created    repository  libs-release-local: maven local", "created    user        dana")

	repoOf := func(name string) map[string]any {
		t.Helper()
		r := st.repos[name]
		if r == nil {
			t.Fatalf("repository %s not created", name)
		}
		return r
	}
	sub := func(m map[string]any, k string) map[string]any { v, _ := m[k].(map[string]any); return v }
	if v := sub(repoOf("libs-release-local"), "local")["versionPolicy"]; v != "releases" {
		t.Errorf("libs-release-local versionPolicy %v", v)
	}
	if v := sub(repoOf("libs-snapshot-local"), "local")["versionPolicy"]; v != "snapshots" {
		t.Errorf("libs-snapshot-local versionPolicy %v", v)
	}
	mc := sub(repoOf("maven-central"), "remote")
	if mc["url"] != "https://repo.example.org/maven2" || mc["timeout"] != "20s" || mc["metadataTTL"] != "1h0m0s" ||
		mc["username"] != nil || mc["password"] != nil {
		t.Errorf("maven-central remote %v", mc)
	}
	nr := sub(repoOf("npm-remote"), "remote")
	if !reflect.DeepEqual(nr["exclude"], []any{"**/private-*/**"}) || nr["include"] != nil {
		t.Errorf("npm-remote patterns %v", nr)
	}
	if pr := sub(repoOf("pypi-remote"), "remote"); pr["url"] != "https://pypi.example.org/simple" || pr["offline"] != true {
		t.Errorf("pypi-remote remote %v", pr)
	}
	if v := sub(repoOf("libs-release"), "virtual"); !reflect.DeepEqual(v["members"], []any{"libs-release-local", "maven-central"}) ||
		v["defaultDeploy"] != "libs-release-local" {
		t.Errorf("libs-release virtual %v", v)
	}
	if v := sub(repoOf("all-npm"), "virtual"); !reflect.DeepEqual(v["members"], []any{"npm"}) || v["defaultDeploy"] != nil {
		t.Errorf("all-npm virtual %v", v)
	}
	if repoOf("npm")["description"] != "npm for everyone" {
		t.Errorf("npm %v", repoOf("npm"))
	}
	for _, name := range []string{"fed-libs", "bower-remote", "release-bundles"} {
		if st.repos[name] != nil {
			t.Errorf("unmapped repository %s created", name)
		}
	}

	if u := st.users["gale"]; u == nil || u["disabled"] != true {
		t.Errorf("gale %v", u)
	}
	if u := st.users["fran.example"]; u == nil || u["email"] != "fran@example.com" {
		t.Errorf("fran.example %v", u)
	}
	if st.users["anonymous"] != nil || st.users["_internal"] != nil {
		t.Error("unmapped users created")
	}
	if g := st.groups["readers"]; g == nil || !reflect.DeepEqual(g["members"], []any{"admin", "dana", "fran.example"}) {
		t.Errorf("readers %v", g)
	}
	if g := st.groups["release-managers"]; g == nil || !reflect.DeepEqual(g["members"], []any{"ellis"}) {
		t.Errorf("release-managers %v", g)
	}

	target := func(name string) string {
		t.Helper()
		tg := st.targets[name]
		if tg == nil {
			t.Fatalf("permission target %s not created", name)
		}
		delete(tg, "createdAt")
		b, _ := json.Marshal(tg)
		return string(b)
	}
	for name, want := range map[string]string{
		"anything":          `{"builds":[],"grants":[{"actions":["read"],"group":"readers"}],"name":"anything","paths":[],"repositories":["*"]}`,
		"dev-deploy":        `{"builds":[],"grants":[{"actions":["read","deploy","delete"],"group":"developers"},{"actions":["read","annotate","deploy"],"user":"dana"}],"name":"dev-deploy","paths":["@acme/**","com/acme/**"],"repositories":["libs-snapshot-local","npm-local"]}`,
		"dev-deploy-builds": `{"builds":["acme-app"],"grants":[{"actions":["read","deploy"],"group":"developers"}],"name":"dev-deploy-builds","paths":[],"repositories":[]}`,
		"any-remote":        `{"builds":[],"grants":[{"actions":["read","deploy"],"group":"readers"}],"name":"any-remote","paths":[],"repositories":["maven-central","npm-remote","pypi-remote"]}`,
		"release-builds":    `{"builds":["**"],"grants":[{"actions":["read","annotate","manage"],"group":"release-managers"}],"name":"release-builds","paths":[],"repositories":[]}`,
	} {
		if got := target(name); got != want {
			t.Errorf("target %s:\n got %s\nwant %s", name, got, want)
		}
	}
	if len(st.targets) != 5 {
		t.Errorf("targets %v", st.targets)
	}

	// The second run finds everything in place.
	writes := len(st.writes)
	p, out := run(t, art, st, false)
	if len(st.writes) != writes {
		t.Errorf("the second run wrote: %v", st.writes[writes:])
	}
	if n := p.Count(); n[Create] != 0 || n[Update] != 0 || n[Failed] != 0 || n[Unchanged] == 0 {
		t.Errorf("second run counts %v:\n%s", n, out)
	}
	wantLines(t, out, "0 created, 0 updated")
}

func TestApplyUpdatesOnlyWhatDiffers(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	run(t, art, st, false)
	// Changes in Stashyard since the first import: a remote's description and timeout, settings Artifactory has
	// no say in (a cleanup policy, an anonymous read), a group member added by hand, a target's grants.
	st.repos["npm-remote"]["description"] = "changed here"
	st.repos["npm-remote"]["anonymousRead"] = true
	st.repos["npm-remote"]["cleanup"] = map[string]any{"enabled": true}
	st.repos["npm-remote"]["remote"].(map[string]any)["timeout"] = "1m0s"
	st.repos["npm-remote"]["remote"].(map[string]any)["passwordSet"] = true
	st.users["helper"] = map[string]any{"username": "helper", "kind": "user"}
	st.groups["developers"]["members"] = []any{"helper", "dana"}
	st.groups["developers"]["externalNames"] = []any{"idp-developers"}
	st.targets["anything"]["grants"] = []any{map[string]any{"group": "developers", "actions": []any{"read"}}}
	st.users["dana"]["email"] = "old@example.com"
	st.users["dana"]["admin"] = true
	writes := len(st.writes)

	p, out := run(t, art, st, true)
	if len(st.writes) != writes {
		t.Fatalf("dry run wrote %v", st.writes[writes:])
	}
	for _, c := range []struct{ kind, name, detail string }{
		{KindRepository, "npm-remote", "description, remote.timeout"},
		{KindGroup, "developers", "members (+1)"},
		{KindPermission, "anything", "grants"},
		{KindUser, "dana", "email"},
	} {
		if it := find(p, c.kind, c.name); it == nil || it.Action != Update || it.Detail != c.detail {
			t.Errorf("%s %s: %+v", c.kind, c.name, it)
		}
	}
	wantLines(t, out, "user dana: admin: the Stashyard user is an admin and stays one")

	run(t, art, st, false)
	r := st.repos["npm-remote"]
	if r["description"] != "npm registry mirror" || r["anonymousRead"] != true || r["cleanup"] == nil ||
		r["remote"].(map[string]any)["timeout"] != "15s" {
		t.Errorf("npm-remote after update: %v", r)
	}
	if _, ok := r["remote"].(map[string]any)["passwordSet"]; ok {
		t.Errorf("passwordSet sent back: %v", r)
	}
	if g := st.groups["developers"]; !reflect.DeepEqual(g["members"], []any{"helper", "dana", "ellis"}) ||
		!reflect.DeepEqual(g["externalNames"], []any{"idp-developers"}) {
		t.Errorf("developers after update: %v", g)
	}
	if u := st.users["dana"]; u["email"] != "dana@example.com" || u["admin"] != true {
		t.Errorf("dana after update: %v", u)
	}
	if p, _ := run(t, art, st, true); p.Count()[Update] != 0 {
		t.Errorf("not converged: %v", p.Count())
	}
}

func TestExistingObjectsOfAnotherKindAreLeftAlone(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	st.repos["npm"] = map[string]any{"name": "npm", "format": "generic", "kind": "local", "local": map[string]any{}}
	st.users["dana"] = map[string]any{"username": "dana", "kind": "service", "ownerGroup": "bots"}
	p, out := run(t, art, st, false)
	wantLines(t, out,
		"unmapped   repository  npm: Stashyard has a generic local repository of this name; Artifactory's is npm virtual",
		"unmapped   user        dana: a Stashyard service account has this name",
		// all-npm's only member is the generic npm, so it is left out.
		`repository all-npm: repositories: member "npm" is a generic repository`)
	if st.repos["npm"]["format"] != "generic" || st.users["dana"]["kind"] != "service" {
		t.Error("an object of another kind was changed")
	}
	if n := p.Count(); n[Failed] != 0 {
		t.Errorf("counts %v", n)
	}
}

func TestApplyGoesOnAfterAFailure(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	st.failOn = "POST /api/v1/repositories"
	ctx := context.Background()
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	p, err := NewPlan(ctx, st, snap)
	if err != nil {
		t.Fatal(err)
	}
	if err := p.Apply(ctx, st); !errors.Is(err, ErrFailed) {
		t.Fatalf("apply = %v", err)
	}
	var out bytes.Buffer
	p.Print(&out, false)
	wantLines(t, out.String(), "failed     repository  npm: server returned 400: invalid: refused by the test", ", 10 failed;")
	if st.users["dana"] == nil || st.targets["anything"] == nil {
		t.Error("the objects after the failures were not applied")
	}
}

func TestSourceErrors(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		override func(w http.ResponseWriter, r *http.Request) bool
		token    string
		want     error
		msg      string
	}{
		{name: "bad token", token: "wrong-token", want: ErrUnauthorized, msg: "HTTP 401: Bad credentials"},
		{name: "forbidden", want: ErrUnauthorized, msg: "HTTP 403", override: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusForbidden)
			// An error message that quotes the token is printed without it.
			_, _ = w.Write([]byte(`{"errors":[{"status":403,"message":"token ` + testToken + ` is not an admin"}]}`))
			return true
		}},
		{name: "wrong base URL", want: ErrNotFound, msg: "is the URL Artifactory's base URL", override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories" {
				http.NotFound(w, r)
				return true
			}
			return false
		}},
		{name: "malformed list", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/users" {
				_, _ = w.Write([]byte(`[{"name": "dana"`))
				return true
			}
			return false
		}},
		{name: "malformed object", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories/npm" {
				_, _ = w.Write([]byte(`"just a string"`))
				return true
			}
			return false
		}},
		{name: "trailing data", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/groups" {
				_, _ = w.Write([]byte(`[] []`))
				return true
			}
			return false
		}},
		{name: "entry without a name", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/groups" {
				_, _ = w.Write([]byte(`[{"uri": "x"}]`))
				return true
			}
			return false
		}},
		{name: "too large", want: ErrTooLarge, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories/npm" {
				_, _ = w.Write([]byte(`{"key":"npm","description":"`))
				_, _ = w.Write(bytes.Repeat([]byte("x"), MaxObjectBytes))
				_, _ = w.Write([]byte(`"}`))
				return true
			}
			return false
		}},
		{name: "server error", msg: "HTTP 500", override: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			art := newFakeArtifactory(t)
			art.override = c.override
			tok := testToken
			if c.token != "" {
				tok = c.token
			}
			s, err := NewSource(art.base(), tok, art.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.Read(ctx)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("Read = %v, want %v with %q", err, c.want, c.msg)
			}
			noSecrets(t, "the error", err.Error())
		})
	}
}

func TestObjectGoneBetweenListAndReadIsReported(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/artifactory/api/security/users/dana" {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}
	_, out := run(t, art, st, true)
	wantLines(t, out, "unmapped   user        dana: listed by Artifactory but not found when read")
}

func TestPagedLists(t *testing.T) {
	ctx := context.Background()
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/artifactory/api/security/users" {
			return false
		}
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"users":[{"name":"dana"}],"cursor":"page-2"}`))
		case "page-2":
			_, _ = w.Write([]byte(`{"users":[{"name":"ellis"},{"name":"dana"}],"cursor":""}`))
		}
		return true
	}
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range snap.Users {
		names = append(names, u["name"].(string))
	}
	if !reflect.DeepEqual(names, []string{"dana", "ellis"}) {
		t.Errorf("users %v", names)
	}

	// A cursor that comes back again is an error, not an endless loop.
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/artifactory/api/security/users" {
			return false
		}
		_, _ = w.Write([]byte(`{"users":[{"name":"dana"}],"cursor":"same"}`))
		return true
	}
	if _, err := art.source(t).Read(ctx); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "cursor repeats") {
		t.Errorf("repeating cursor: %v", err)
	}
}

func TestTokenNotForwardedOnRedirectToAnotherHost(t *testing.T) {
	ctx := context.Background()
	var leaked []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("Authorization")+r.Header.Get("X-JFrog-Art-Api"))
		_, _ = w.Write([]byte(`[]`))
	}))
	defer other.Close()
	for _, tok := range []string{testToken, "AKCp-test-api-key-not-real"} {
		art := newFakeArtifactory(t)
		art.override = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories" {
				http.Redirect(w, r, other.URL+"/artifactory/api/repositories", http.StatusFound)
				return true
			}
			return false
		}
		s, err := NewSource(art.base(), tok, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Read(ctx)
		if err == nil || !strings.Contains(err.Error(), "refusing to follow a redirect") {
			t.Errorf("Read = %v", err)
		}
		if strings.Contains(err.Error(), tok) {
			t.Errorf("the error holds the token: %v", err)
		}
	}
	if len(leaked) != 0 {
		t.Errorf("the other host was asked: %q", leaked)
	}

	// A redirect on the same server is followed, with the token.
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/artifactory/api/repositories":
			http.Redirect(w, r, "/artifactory/api/moved-repositories", http.StatusMovedPermanently)
			return true
		case "/artifactory/api/moved-repositories":
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			_, _ = w.Write([]byte(`[{"key": "npm"}]`))
			return true
		}
		return false
	}
	snap, err := art.source(t).Read(ctx)
	if err != nil || len(snap.Repositories) != 1 {
		t.Errorf("Read through a same-host redirect = %v, %v", snap, err)
	}
}

func TestAPIKeyHeader(t *testing.T) {
	art := newFakeArtifactory(t)
	var got http.Header
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`[]`))
		return true
	}
	s, err := NewSource(art.base(), "AKCp-test-api-key-not-real", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-JFrog-Art-Api") != "AKCp-test-api-key-not-real" || got.Get("Authorization") != "" {
		t.Errorf("headers %v", got)
	}
}

func TestNewSourceRefusesCredentialsInTheURL(t *testing.T) {
	for _, u := range []string{"artifactory.example.com", "ftp://artifactory.example.com", "https://u:p@artifactory.example.com/artifactory",
		"https://artifactory.example.com/artifactory?token=x"} {
		if _, err := NewSource(u, testToken, nil); err == nil {
			t.Errorf("NewSource(%q) accepted", u)
		}
	}
	if _, err := NewSource("https://artifactory.example.com/artifactory/", "", nil); err == nil {
		t.Error("an empty token accepted")
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if tok, err := ReadToken(file("ok", "  "+testToken+"\n")); err != nil || tok != testToken {
		t.Errorf("ReadToken = %q, %v", tok, err)
	}
	for name, body := range map[string]string{"empty": "\n", "two": "a\nb\n", "space": "a b",
		"large": strings.Repeat("x", MaxTokenBytes+1)} {
		if _, err := ReadToken(file(name, body)); err == nil {
			t.Errorf("ReadToken(%s) accepted", name)
		} else if strings.Contains(err.Error(), body) && body != "\n" {
			t.Errorf("ReadToken(%s) error quotes the file: %v", name, err)
		}
	}
	if _, err := ReadToken(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file accepted")
	}
}

func TestVirtualCycleIsBroken(t *testing.T) {
	snap := &Snapshot{Repositories: []map[string]any{
		{"key": "a", "rclass": "virtual", "packageType": "npm", "repositories": []any{"b"}},
		{"key": "b", "rclass": "virtual", "packageType": "npm", "repositories": []any{"a"}},
	}}
	m := Map(snap, nil)
	if len(m.repos) != 2 || m.repos[0].r.Name != "b" || len(m.repos[0].r.Virtual.Members) != 0 ||
		!reflect.DeepEqual(m.repos[1].r.Virtual.Members, []string{"b"}) {
		t.Errorf("repos %+v %+v", m.repos[0].r.Virtual, m.repos[1].r.Virtual)
	}
	if len(m.Notes) != 1 || !strings.Contains(m.Notes[0].Reason, "cycle") {
		t.Errorf("notes %v", m.Notes)
	}
}

func TestOutputHasNoControlCharacters(t *testing.T) {
	ctx := context.Background()
	snap := &Snapshot{Groups: []map[string]any{{"name": "evil\x1b[31m\u009b group", "description": "x"}},
		Users: []map[string]any{{"name": "bad\x1b]0;title\x07"}}}
	p, err := NewPlan(ctx, newFakeStashyard(), snap)
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	p.Print(&out, true)
	if strings.ContainsAny(out.String(), "\x1b\x07\u009b") {
		t.Errorf("control characters in the output: %q", out.String())
	}
	if !strings.Contains(out.String(), "create     group       evil-31m-group") {
		t.Errorf("output: %s", out.String())
	}
}

func TestDotNamesAreRefused(t *testing.T) {
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/artifactory/api/repositories" {
			_, _ = w.Write([]byte(`[{"key": ".."}]`))
			return true
		}
		return false
	}
	if _, err := art.source(t).Read(context.Background()); !errors.Is(err, ErrMalformed) {
		t.Errorf("Read = %v", err)
	}
}
