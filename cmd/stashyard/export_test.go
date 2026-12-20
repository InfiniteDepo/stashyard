// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestCLIExportImport moves users, service accounts, groups, permission targets, repositories and CI trust rules
// out and back in: the export holds no secret, importing it is idempotent, and it restores what was deleted.
func TestCLIExportImport(t *testing.T) {
	base, dbURL := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json")}}
	adminKey := strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	c.env["STASHYARD_TOKEN"] = adminKey
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	read := func(p string) string {
		b, err := os.ReadFile(p) //nolint:gosec // G304: the test's own file
		if err != nil {
			t.Fatal(err)
		}
		return string(b)
	}

	// An SSO user, as a sign-in creates it.
	ctx := context.Background()
	pool, err := pgxpool.New(ctx, dbURL)
	if err != nil {
		t.Fatal(err)
	}
	defer pool.Close()
	store := iam.NewStore(pool, nil)
	sso := iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "subject-0001", Username: "carol",
		DisplayName: "Carol", Email: "owner@example.com"}
	if _, err := store.UpsertExternalUser(ctx, sso); err != nil {
		t.Fatal(err)
	}

	const alicePassword = "alice password long enough"
	c.ok(alicePassword+"\n", "admin", "users", "create", "-password-stdin", "-display-name", "Alice", "-email",
		"owner@example.com", "alice")
	c.ok("", "admin", "users", "create", "bob")
	c.ok("", "admin", "users", "disable", "bob")
	c.ok("", "admin", "groups", "put", "release-bots", "-token-max-lifetime", "30d", "-token-default-lifetime", "7d")
	c.ok("", "admin", "users", "create", "-service", "-owner-group", "release-bots", "-display-name", "CI", "ci-publisher")
	// A disabled service account stays disabled through the round trip, so its ciTrust rules stay off.
	c.ok("", "admin", "users", "create", "-service", "-owner-group", "release-bots", "old-bot")
	c.ok("", "admin", "users", "disable", "old-bot")
	// A group whose members include a service account and an SSO user: an import must create them first.
	c.ok("", "admin", "groups", "put", "developers", "-members", "alice,ci-publisher,carol", "-external-names", "idp-devs",
		"-description", "Everyone who builds software")
	c.ok("", "apply", "-f", file("setup.yaml", `
repositories:
  - {name: libs, format: generic, kind: local}
permissions:
  - name: libs
    repositories: [libs]
    paths: ["com/example/**"]
    grants:
      - {group: developers, actions: [read]}
      - {user: ci-publisher, actions: [read, deploy]}
      - {user: carol, actions: [read, annotate]}
  - name: app-builds
    builds: ["app-*"]
    grants:
      - {everyone: true, actions: [read]}
      - {user: ci-publisher, actions: [deploy, annotate]}
ciTrust:
  - name: example-repo-main
    issuer: https://ci.example.org
    audience: https://registry.example.org
    claims: {repository: example-org/example-repo}
    serviceAccount: ci-publisher
    tokenLifetime: 1h
`))

	// An artifact with properties, in a repository that stays, and one in libs, which is deleted below.
	c.ok("", "apply", "-f", file("docs.yaml", "repositories:\n  - {name: docs, format: generic, kind: local}\n"))
	api := func(method, path, body string) {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, method, base+path, strings.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+adminKey)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		b, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode/100 != 2 {
			t.Fatalf("%s %s: %s %s", method, path, res.Status, b)
		}
	}
	get := func(path string) string {
		t.Helper()
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, base+path, nil)
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Authorization", "Bearer "+adminKey)
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		b, _ := io.ReadAll(res.Body)
		return string(b)
	}
	api("PUT", "/generic/docs/guide/index.html", "<p>guide</p>")
	api("PUT", "/api/v1/repositories/docs/properties?path=guide/index.html", `{"properties": {"team": "docs", "release.channel": "stable"}}`)
	api("PUT", "/generic/libs/com/example/a.jar", "jar")
	api("PUT", "/api/v1/repositories/libs/properties?path=com/example/a.jar", `{"properties": {"qa": "passed"}}`)

	export := filepath.Join(dir, "export.yaml")
	c.ok("", "admin", "export", "-o", export)
	first := read(export)
	for _, want := range []string{"users:", "serviceAccounts:", "groups:", "repositories:", "permissions:", "ciTrust:",
		"username: alice", "externalId: subject-0001", "source: oidc:corp", "name: ci-publisher", "ownerGroup: release-bots",
		"tokenMaxLifetime: 720h0m0s", "tokenDefaultLifetime: 168h0m0s", "example-repo-main", "disabled: true", "artifactProperties:",
		"path: guide/index.html", "release.channel: stable", "qa: passed", "name: app-builds", "everyone: true",
		"- app-*"} {
		if !strings.Contains(first, want) {
			t.Errorf("export lacks %q:\n%s", want, first)
		}
	}
	// No secrets, and nothing the server sets.
	for _, bad := range []string{alicePassword, adminKey, "$2a$", "password", "passwordSet", "createdAt", "ssoMembers",
		"lastLoginAt", "token:"} {
		if strings.Contains(strings.ToLower(stripComments(first)), strings.ToLower(bad)) {
			t.Errorf("export contains %q:\n%s", bad, first)
		}
	}

	// Importing into the same server changes nothing, however often.
	for range 2 {
		if out := c.ok("", "admin", "import", "-f", export); !strings.Contains(out, `"created": []`) {
			t.Errorf("re-import created objects: %s", out)
		}
		if again := c.ok("", "admin", "export"); again != first {
			t.Errorf("export after re-import:\n%s\nwant\n%s", again, first)
		}
	}

	// Delete it all, then import: the same configuration comes back.
	for _, cmd := range [][]string{{"permissions", "delete", "libs"}, {"permissions", "delete", "app-builds"},
		{"repos", "delete", "libs"}} {
		c.ok("", append([]string{"admin"}, cmd...)...)
	}
	if err := store.DeleteTrustRule(ctx, "example-repo-main"); err != nil {
		t.Fatal(err)
	}
	for _, u := range []string{"alice", "bob", "carol", "ci-publisher", "old-bot"} {
		c.ok("", "admin", "users", "delete", u)
	}
	for _, g := range []string{"developers", "release-bots"} {
		c.ok("", "admin", "groups", "delete", g)
	}
	api("PUT", "/api/v1/repositories/docs/properties?path=guide/index.html", `{"properties": {"team": "web"}}`)
	out := c.ok("", "admin", "import", "-f", export)
	for _, want := range []string{"user/alice", "user/carol", "serviceAccount/ci-publisher", "group/developers",
		"repository/libs", "permission/libs", "permission/app-builds", "ciTrust/example-repo-main", "artifactProperties/docs/guide/index.html"} {
		if !strings.Contains(out, want) {
			t.Errorf("import did not report %s: %s", want, out)
		}
	}
	// Each artifact whose properties the import changed has its own audit entry, like a change in the portal.
	if body := get("/api/v1/audit?action=artifact.properties&target=docs/guide/index.html"); !strings.Contains(body, `"via":"config as code"`) ||
		!strings.Contains(body, `"release.channel":"stable"`) || !strings.Contains(body, `"actor":"admin"`) {
		t.Errorf("import audit: %s", body)
	}
	// The deleted repository came back empty: its artifact's properties have nothing to attach to.
	if !strings.Contains(out, `"skipped": [`) || !strings.Contains(out, "artifactProperties/libs/com/example/a.jar") {
		t.Errorf("import did not skip the missing artifact: %s", out)
	}
	api("PUT", "/generic/libs/com/example/a.jar", "jar")
	c.ok("", "admin", "import", "-f", export)
	if again := c.ok("", "admin", "export"); again != first {
		t.Errorf("export after the round trip:\n%s\nwant\n%s", again, first)
	}
	// A restored local user has no password until an admin sets one; a restored SSO user is the one their next
	// sign-in finds.
	if out := c.ok("", "admin", "users", "get", "alice"); !strings.Contains(out, `"passwordSet": false`) {
		t.Errorf("restored alice: %s", out)
	}
	if out := c.ok("", "admin", "users", "get", "old-bot"); !strings.Contains(out, `"disabled": true`) {
		t.Errorf("restored disabled service account: %s", out)
	}
	if u, err := store.UpsertExternalUser(ctx, sso); err != nil || u.Username != "carol" {
		t.Errorf("sign-in after restore: %v %v", u, err)
	}

	// JSON works the same way, and -only picks sections.
	jsonExport := filepath.Join(dir, "export.json")
	c.ok("", "admin", "export", "-format", "json", "-o", jsonExport)
	if out := c.ok("", "admin", "import", "-f", jsonExport); !strings.Contains(out, `"created": []`) {
		t.Errorf("JSON import: %s", out)
	}
	if out := c.ok("", "admin", "export", "-only", "groups,permissions"); strings.Contains(out, "\nusers:") ||
		strings.Contains(out, "\nrepositories:") || !strings.Contains(out, "\ngroups:") || !strings.Contains(out, "\npermissions:") {
		t.Errorf("-only groups,permissions:\n%s", out)
	}
	if code, _, errb := c.run("", "admin", "export", "-only", "tokens"); code != 1 || !strings.Contains(errb, "unknown section") {
		t.Errorf("-only tokens: %d %s", code, errb)
	}

	// A document cannot change a user's source, turn a service account into a user, or remove the last admin.
	for name, doc := range map[string]string{
		"source":  "users:\n  - {username: carol}\n",
		"service": "users:\n  - {username: ci-publisher}\n",
		"no id":   "users:\n  - {username: dave, source: oidc:corp}\n",
		"bad src": "users:\n  - {username: dave, source: kerberos, externalId: x}\n",
		"no prov": "users:\n  - {username: dave, source: \"github:\", externalId: x}\n",
		"admin":   "users:\n  - {username: admin, admin: false}\n",
	} {
		if code, _, errb := c.run("", "admin", "import", "-f", file("bad.yaml", doc)); code != 1 || !strings.Contains(errb, "400") {
			t.Errorf("%s: %d %s", name, code, errb)
		}
	}
	if code, _, _ := c.run("", "admin", "users", "get", "dave"); code != 1 {
		t.Error("a refused user was created")
	}
}

// stripComments drops the export's leading comment lines.
func stripComments(s string) string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if !strings.HasPrefix(l, "#") {
			out = append(out, l)
		}
	}
	return strings.Join(out, "\n")
}
