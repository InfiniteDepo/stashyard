// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

// artToken is the token the fake Artifactory accepts; not a real token of anything.
const artToken = "test-token-not-real-0123456789"

// fakeArtifactory serves the importer's recorded, sanitised Artifactory responses to requests with artToken.
func fakeArtifactory(t *testing.T) *httptest.Server {
	t.Helper()
	dir := filepath.Join("..", "..", "internal", "artifactoryimport", "testdata", "artifactory")
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer "+artToken {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"errors":[{"status":401,"message":"Bad credentials"}]}`))
			return
		}
		rel, ok := strings.CutPrefix(r.URL.Path, "/artifactory/")
		b, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(rel)+".json"))
		if !ok || err != nil || strings.Contains(rel, "..") {
			http.NotFound(w, r)
			return
		}
		_, _ = w.Write(b)
	}))
	t.Cleanup(srv.Close)
	return srv
}

// stubLookup resolves the testdata's remote hosts without the network: the example.org ones to a documentation
// address, the corp one to a private address.
func stubLookup(_ context.Context, host string) ([]netip.Addr, error) {
	switch host {
	case "repo.example.org", "registry.example.org", "pypi.example.org", "conda.example.org":
		return []netip.Addr{netip.MustParseAddr("203.0.113.10")}, nil
	case "npm.corp.example.com":
		return []netip.Addr{netip.MustParseAddr("10.20.30.40")}, nil
	}
	return nil, errors.New("no such host")
}

func TestCLIArtifactoryImport(t *testing.T) {
	lookupRemoteHost = stubLookup
	t.Cleanup(func() { lookupRemoteHost = nil })
	// A master key, so the test can store an existing remote's password (a test key, not a real one).
	base, _ := startNodeWith(t, func(cfg *config.Config) {
		cfg.Secrets.Key = base64.StdEncoding.EncodeToString([]byte(strings.Repeat("k", 32)))
	})
	art := fakeArtifactory(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	file := func(name, body string, mode os.FileMode) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), mode); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(p, mode); err != nil {
			t.Fatal(err)
		}
		return p
	}
	tokenFile := file("artifactory-token", artToken+"\n", 0o600)
	secrets := []string{artToken, "MASKED-SECRET-PLACEHOLDER-1", "CREDENTIAL-IN-URL-PLACEHOLDER", c.env["STASHYARD_TOKEN"],
		"existing-remote-password"}
	importer := func(extra ...string) (int, string, string) {
		t.Helper()
		code, out, errb := c.run("", append([]string{"admin", "artifactory-import", "-url", art.URL + "/artifactory",
			"-token-file", tokenFile}, extra...)...)
		for _, s := range secrets {
			if strings.Contains(out, s) || strings.Contains(errb, s) {
				t.Errorf("the output holds a secret: %q\n%s\n%s", s, out, errb)
			}
		}
		return code, out, errb
	}
	auditCount := func() int {
		t.Helper()
		return strings.Count(c.ok("", "admin", "audit", "-format", "jsonl"), "\n")
	}
	contains := func(out string, lines ...string) {
		t.Helper()
		for _, l := range lines {
			if !strings.Contains(out, l) {
				t.Errorf("output lacks %q:\n%s", l, out)
			}
		}
	}
	get := func(args ...string) (string, bool) {
		t.Helper()
		code, out, _ := c.run("", append([]string{"admin"}, args...)...)
		return out, code == 0
	}

	// Objects Stashyard has already under names Artifactory uses: a remote for another host with stored
	// credentials, a local repository, a disabled user, a group and a permission target.
	c.ok("", "admin", "repos", "create", "-f", file("mc.yaml", "name: maven-central\nformat: maven\nkind: remote\n"+
		"remote:\n  url: https://maven.other.example.net/\n  username: svc\n  password: existing-remote-password\n", 0o600))
	c.ok("", "admin", "repos", "create", "team-local", "-format", "generic", "-kind", "local", "-description", "not the team's")
	c.ok("", "admin", "users", "create", "-email", "dana@example.com", "dana")
	c.ok("", "admin", "users", "disable", "dana")
	c.ok("", "admin", "groups", "put", "developers", "-description", "ours")
	c.ok("", "admin", "permissions", "put", "-f", file("t.yaml", "name: any-remote\nrepositories: [\"*\"]\ngrants:\n  - group: developers\n    actions: [read]\n", 0o600))
	seeded := [][]string{{"repos", "get", "maven-central"}, {"repos", "get", "team-local"}, {"users", "get", "dana"},
		{"users", "get", "admin"}, {"groups", "get", "developers"}, {"permissions", "get", "any-remote"}}
	snapshot := func() []string {
		t.Helper()
		var out []string
		for _, args := range seeded {
			s, ok := get(args...)
			if !ok {
				t.Fatalf("%v is gone", args)
			}
			out = append(out, s)
		}
		return out
	}
	was := snapshot()
	notImported := []string{
		"\nNot imported:\n",
		"  user admin: a user with this name already exists in Stashyard",
		"  user dana: a user with this name already exists in Stashyard",
		`  user ellis: will be created by SSO/LDAP at first sign-in (Artifactory realm "saml")`,
		`  user gale: not enabled in Artifactory (status "disabled"), so it is not created here`,
		"  group developers: a group with this name already exists in Stashyard",
		"  repository maven-central: a repository with this name already exists in Stashyard",
		"  repository team-local: a repository with this name already exists in Stashyard",
		"  repository localhost-remote: its URL names this machine (localhost); pass -allow-internal-remotes to import it",
		"  repository corp-npm: its URL names or resolves to a loopback, private or link-local address",
		"  permission any-remote (Artifactory: Any Remote): a permission target with this name already exists in Stashyard",
		`  permission team-deploy: it names repository "team-local", which Stashyard has but this import did not create`,
		`  permission dev-deploy: its repo section has exclude patterns`,
		`  permission bad-include: its repo include pattern "**.tgz" has no Stashyard equivalent`,
		`  permission mixed-ref: it names repository "bower-remote", which is not imported`,
	}

	// A dry run plans, changes nothing, and exits 1 because objects are not imported. A token file others can
	// read gets a warning.
	if err := os.Chmod(tokenFile, 0o644); err != nil {
		t.Fatal(err)
	}
	before := auditCount()
	code, out, errb := importer("-dry-run")
	if code != 1 || !strings.Contains(errb, "some objects were not imported") {
		t.Fatalf("dry run = %d: %s\n%s", code, errb, out)
	}
	contains(errb, "warning: the token file", "can be read by other users")
	contains(out, append(notImported, "(dry run)", "create     repository  npm-remote: npm remote", "create     repository  libs-release: maven virtual",
		"create     user        fran.example", "create     group       readers: 1 members", "create     permission  dev-read",
		"repository maven-central: username/password: remote credentials are not imported", "Dry run: nothing was changed.")...)
	if auditCount() != before {
		t.Error("the dry run changed something")
	}
	if _, ok := get("repos", "get", "npm-remote"); ok {
		t.Error("the dry run created a repository")
	}
	if err := os.Chmod(tokenFile, 0o600); err != nil {
		t.Fatal(err)
	}

	// The import creates what it can, against the real server's checks; existing objects stay as they were.
	code, out, errb = importer()
	if code != 1 || strings.Contains(errb, "warning") {
		t.Fatalf("import = %d: %s\n%s", code, errb, out)
	}
	contains(out, append(notImported, "created    repository  all-npm: npm virtual", "created    permission  release-builds", "0 unchanged")...)
	if strings.Contains(out, "failed") {
		t.Errorf("failures:\n%s", out)
	}
	if auditCount() <= before {
		t.Error("the import left no audit entries, so the counts below prove nothing")
	}
	if now := snapshot(); !reflect.DeepEqual(now, was) {
		t.Errorf("an existing object changed:\n got %v\nwant %v", now, was)
	}
	var mc struct {
		Remote struct{ URL, Username string }
	}
	if s, _ := get("repos", "get", "maven-central"); json.Unmarshal([]byte(s), &mc) != nil ||
		mc.Remote.URL != "https://maven.other.example.net/" || mc.Remote.Username != "svc" {
		t.Errorf("maven-central: %s", s)
	}
	for _, args := range [][]string{{"users", "get", "ellis"}, {"users", "get", "gale"}, {"repos", "get", "localhost-remote"},
		{"repos", "get", "corp-npm"}, {"permissions", "get", "team-deploy"}, {"permissions", "get", "dev-deploy"}} {
		if _, ok := get(args...); ok {
			t.Errorf("%v was created", args)
		}
	}
	var lr struct {
		Virtual struct {
			Members       []string
			DefaultDeploy string
		}
	}
	if s, _ := get("repos", "get", "libs-release"); json.Unmarshal([]byte(s), &lr) != nil ||
		!reflect.DeepEqual(lr.Virtual.Members, []string{"libs-release-local"}) || lr.Virtual.DefaultDeploy != "libs-release-local" {
		t.Errorf("libs-release: %+v", lr)
	}
	var pr struct {
		Remote struct{ URL, Username string }
	}
	if s, _ := get("repos", "get", "pypi-remote"); json.Unmarshal([]byte(s), &pr) != nil ||
		pr.Remote.URL != "https://pypi.example.org/simple" || pr.Remote.Username != "" {
		t.Errorf("pypi-remote: %+v", pr)
	}
	var fran struct {
		Disabled, PasswordSet bool
		Source                string
	}
	if s, _ := get("users", "get", "fran.example"); json.Unmarshal([]byte(s), &fran) != nil || fran.Disabled || fran.PasswordSet || fran.Source != "local" {
		t.Errorf("fran.example: %+v", fran)
	}
	// dana is the existing, disabled user: not imported, so not made a member.
	var readers struct{ Members []string }
	if s, _ := get("groups", "get", "readers"); json.Unmarshal([]byte(s), &readers) != nil ||
		!reflect.DeepEqual(readers.Members, []string{"fran.example"}) {
		t.Errorf("readers: %+v", readers)
	}
	// Every target the import created names only repositories it created.
	created := map[string]bool{}
	for _, l := range strings.Split(out, "\n") {
		if f := strings.Fields(l); len(f) >= 3 && f[0] == "created" && f[1] == "repository" {
			created[strings.TrimSuffix(f[2], ":")] = true
		}
	}
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) < 3 || f[0] != "created" || f[1] != "permission" {
			continue
		}
		var tg struct{ Repositories []string }
		s, _ := get("permissions", "get", strings.TrimSuffix(f[2], ":"))
		if err := json.Unmarshal([]byte(s), &tg); err != nil {
			t.Fatal(err)
		}
		for _, r := range tg.Repositories {
			if !created[r] {
				t.Errorf("target %s names %s, which the import did not create", f[2], r)
			}
		}
	}
	var anything struct{ Repositories []string }
	if s, _ := get("permissions", "get", "anything"); json.Unmarshal([]byte(s), &anything) != nil ||
		slices.Contains(anything.Repositories, "*") || slices.Contains(anything.Repositories, "team-local") || len(anything.Repositories) == 0 {
		t.Errorf("anything: %+v", anything)
	}

	// A second run finds everything in place, writes nothing and reports the same objects.
	before = auditCount()
	code, out, _ = importer()
	if code != 1 {
		t.Fatalf("second import = %d:\n%s", code, out)
	}
	contains(out, append(notImported, "0 created,", "unchanged  repository  libs-release", "unchanged  permission  dev-read",
		"unchanged  group       readers", "unchanged  user        fran.example")...)
	if after := auditCount(); after != before {
		t.Errorf("the second run changed something: %d audit entries before, %d after\n%s", before, after, out)
	}
	if now := snapshot(); !reflect.DeepEqual(now, was) {
		t.Errorf("an existing object changed on the second run")
	}

	// With -allow-internal-remotes the internal remotes are imported too.
	code, out, _ = importer("-allow-internal-remotes")
	contains(out, "created    repository  localhost-remote: npm remote", "created    repository  corp-npm: npm remote")
	if code != 1 {
		t.Errorf("import with -allow-internal-remotes = %d", code)
	}

	// A refused token, bad flags.
	bad := file("bad-token", "wrong-token-not-real\n", 0o600)
	code, _, errb = c.run("", "admin", "artifactory-import", "-url", art.URL+"/artifactory", "-token-file", bad)
	if code != 1 || !strings.Contains(errb, "artifactory refused the token") || strings.Contains(errb, "wrong-token-not-real") {
		t.Errorf("bad token = %d %s", code, errb)
	}
	for _, args := range [][]string{{}, {"-url", art.URL}, {"-token-file", tokenFile}, {"-url", art.URL, "-token-file", filepath.Join(dir, "missing")},
		{"-url", "https://u:p@artifactory.example.com", "-token-file", tokenFile}} {
		if code, _, _ := c.run("", append([]string{"admin", "artifactory-import"}, args...)...); code != 1 {
			t.Errorf("artifactory-import %v succeeded", args)
		}
	}
}
