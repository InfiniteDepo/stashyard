// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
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

func TestCLIArtifactoryImport(t *testing.T) {
	base, _ := startNode(t)
	art := fakeArtifactory(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	tokenFile := filepath.Join(dir, "artifactory-token")
	if err := os.WriteFile(tokenFile, []byte(artToken+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	secrets := []string{artToken, "MASKED-SECRET-PLACEHOLDER-1", "CREDENTIAL-IN-URL-PLACEHOLDER", c.env["STASHYARD_TOKEN"]}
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

	// A dry run plans everything and changes nothing.
	before := auditCount()
	code, out, errb := importer("-dry-run")
	if code != 0 {
		t.Fatalf("dry run = %d: %s\n%s", code, errb, out)
	}
	contains(out, "(dry run)", "create     repository  maven-central: maven remote", "create     repository  libs-release: maven virtual",
		"create     user        dana", "create     group       readers: 3 members", "create     permission  dev-deploy",
		"unmapped   repository  fed-libs", "repository maven-central: username/password: remote credentials are not imported",
		"Dry run: nothing was changed.")
	if auditCount() != before {
		t.Error("the dry run changed something")
	}
	if code, _, _ := c.run("", "admin", "repos", "get", "maven-central"); code == 0 {
		t.Error("the dry run created a repository")
	}

	// The import creates every object, against the real server's checks.
	code, out, errb = importer()
	if code != 0 {
		t.Fatalf("import = %d: %s\n%s", code, errb, out)
	}
	contains(out, "created    repository  all-npm: npm virtual", "created    permission  release-builds", "0 unchanged")
	if auditCount() <= before {
		t.Error("the import left no audit entries, so the counts below prove nothing")
	}
	if strings.Contains(out, "failed") {
		t.Errorf("failures:\n%s", out)
	}
	var mc struct {
		Format, Kind string
		Remote       struct {
			URL, Timeout, MetadataTTL, Username string
			PasswordSet                         bool
		}
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "repos", "get", "maven-central")), &mc); err != nil {
		t.Fatal(err)
	}
	if mc.Format != "maven" || mc.Kind != "remote" || mc.Remote.URL != "https://repo.example.org/maven2" ||
		mc.Remote.Timeout != "20s" || mc.Remote.MetadataTTL != "1h0m0s" || mc.Remote.Username != "" || mc.Remote.PasswordSet {
		t.Errorf("maven-central: %+v", mc)
	}
	var lr struct {
		Virtual struct {
			Members       []string
			DefaultDeploy string
		}
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "repos", "get", "libs-release")), &lr); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(lr.Virtual.Members, []string{"libs-release-local", "maven-central"}) || lr.Virtual.DefaultDeploy != "libs-release-local" {
		t.Errorf("libs-release: %+v", lr)
	}
	var gale struct {
		Disabled, PasswordSet bool
		Source                string
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "users", "get", "gale")), &gale); err != nil {
		t.Fatal(err)
	}
	if !gale.Disabled || gale.PasswordSet || gale.Source != "local" {
		t.Errorf("gale: %+v", gale)
	}
	var readers struct{ Members []string }
	if err := json.Unmarshal([]byte(c.ok("", "admin", "groups", "get", "readers")), &readers); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(readers.Members, []string{"admin", "dana", "fran.example"}) {
		t.Errorf("readers: %+v", readers)
	}
	var dd struct {
		Repositories, Paths []string
		Grants              []struct {
			User, Group string
			Actions     []string
		}
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "permissions", "get", "dev-deploy")), &dd); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(dd.Repositories, []string{"libs-snapshot-local", "npm-local"}) || len(dd.Grants) != 2 {
		t.Errorf("dev-deploy: %+v", dd)
	}
	var danaPerms struct {
		Repositories []struct {
			Repository string
			Actions    []string
		}
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "users", "permissions", "dana")), &danaPerms); err != nil {
		t.Fatal(err)
	}
	if len(danaPerms.Repositories) == 0 {
		t.Errorf("dana has no permissions: %+v", danaPerms)
	}

	// A second run finds everything in place and writes nothing.
	before = auditCount()
	code, out, errb = importer()
	if code != 0 {
		t.Fatalf("second import = %d: %s\n%s", code, errb, out)
	}
	contains(out, "0 created, 0 updated", "unchanged  repository  libs-release", "unchanged  permission  dev-deploy",
		"unchanged  group       readers", "unchanged  user        dana")
	if after := auditCount(); after != before {
		t.Errorf("the second run changed something: %d audit entries before, %d after\n%s", before, after, out)
	}

	// A change in Stashyard is put back on the next run, and only it.
	file := filepath.Join(dir, "change.yaml")
	if err := os.WriteFile(file, []byte("description: changed here\nanonymousRead: true\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("", "admin", "repos", "update", "npm-remote", "-f", file)
	c.ok("", "admin", "groups", "put", "developers", "-members", "ellis", "-external-names", "idp-developers",
		"-description", "Developers", "-token-max-lifetime", "30d")
	code, out, _ = importer()
	if code != 0 {
		t.Fatalf("third import = %d: %s", code, out)
	}
	contains(out, "updated    repository  npm-remote: description", "updated    group       developers: members (+1)",
		"0 created, 2 updated")
	var devs struct {
		Members, ExternalNames []string
		TokenMaxLifetime       string
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "groups", "get", "developers")), &devs); err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(devs.Members, []string{"dana", "ellis"}) || !reflect.DeepEqual(devs.ExternalNames, []string{"idp-developers"}) ||
		devs.TokenMaxLifetime == "" {
		t.Errorf("developers: %+v", devs)
	}
	var nr struct {
		Description   string
		AnonymousRead bool
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "repos", "get", "npm-remote")), &nr); err != nil {
		t.Fatal(err)
	}
	if nr.Description != "npm registry mirror" || !nr.AnonymousRead {
		t.Errorf("npm-remote: %+v", nr)
	}

	// A refused token, bad flags.
	bad := filepath.Join(dir, "bad-token")
	if err := os.WriteFile(bad, []byte("wrong-token-not-real\n"), 0o600); err != nil {
		t.Fatal(err)
	}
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
