// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"maps"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestCLICITrust(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	type rule struct {
		Name, Issuer, Audience, ServiceAccount, TokenLifetime string
		Claims                                                map[string]string
		Repositories                                          []string
		ReadOnly                                              bool
	}
	get := func(name string) rule {
		t.Helper()
		var r rule
		if err := json.Unmarshal([]byte(c.ok("", "admin", "ci-trust", "get", name)), &r); err != nil {
			t.Fatal(err)
		}
		return r
	}

	c.ok("", "admin", "groups", "put", "release-bots")
	c.ok("", "admin", "users", "create", "-service", "-owner-group", "release-bots", "ci-publisher")
	c.ok("", "admin", "ci-trust", "create", "example-repo-main", "-issuer", "https://token.actions.githubusercontent.com",
		"-audience", "https://registry.example.org", "-claim", "repository=example-org/example-repo",
		"-claim", "ref=refs/heads/main", "-service-account", "ci-publisher", "-repositories", "libs-release,libs-snapshot",
		"-read-only", "-token-lifetime", "30m")
	r := get("example-repo-main")
	if r.Issuer != "https://token.actions.githubusercontent.com" || r.ServiceAccount != "ci-publisher" || !r.ReadOnly ||
		r.TokenLifetime != "30m0s" || len(r.Repositories) != 2 ||
		!maps.Equal(r.Claims, map[string]string{"repository": "example-org/example-repo", "ref": "refs/heads/main"}) {
		t.Errorf("created rule = %+v", r)
	}
	c.ok("", "admin", "ci-trust", "create", "-f", file("ado.yaml", "name: ado-release\nissuer: https://vstoken.dev.azure.com/00000000-0000-0000-0000-000000000000\n"+
		"audience: api://AzureADTokenExchange\nclaims: {sub: sc://example-org/example-project/stashyard-release}\nserviceAccount: ci-publisher\n"))
	if r := get("ado-release"); r.TokenLifetime != "1h0m0s" || r.ReadOnly {
		t.Errorf("rule from a file = %+v", r)
	}

	// Mistakes: create refuses to replace, and the server's checks come through.
	for _, tc := range []struct {
		args []string
		want string
	}{
		{[]string{"create", "example-repo-main", "-issuer", "https://ci.example.org", "-audience", "a", "-claim", "sub=x",
			"-service-account", "ci-publisher"}, "exists"},
		{[]string{"create", "x", "-issuer", "https://ci.example.org"}, "-audience, -claim, -service-account"},
		{[]string{"create", "x", "-issuer", "http://ci.example.org", "-audience", "a", "-claim", "sub=x",
			"-service-account", "ci-publisher"}, "must be an https URL"},
		{[]string{"create", "x", "-issuer", "https://ci.example.org", "-audience", "a", "-claim", "sub=x",
			"-service-account", "release-bots"}, "not a service account"},
		{[]string{"create", "x", "-claim", "no-pattern"}, "claim=pattern"},
		{[]string{"create", "x", "-f", file("x.yaml", "name: x\n")}, "either -f"},
		{[]string{"create", "-f", file("noname.yaml", "issuer: https://ci.example.org\n")}, "needs a name"},
		{[]string{"update", "example-repo-main"}, "fields to change"},
		{[]string{"update", "ghost", "-audience", "a"}, "404"},
		{[]string{"update", "example-repo-main", "-f", file("rename.yaml", "name: other\n")}, "rename"},
		{[]string{"update", "example-repo-main", "-token-lifetime", "13h"}, "tokenLifetime"},
		{[]string{"get"}, "exactly one rule name"},
		{[]string{"list", "extra"}, "no arguments"},
		{[]string{"list", "-format", "xml"}, "json or yaml"},
		{[]string{"frobnicate"}, "unknown command"},
	} {
		if code, _, errb := c.run("", append([]string{"admin", "ci-trust"}, tc.args...)...); code != 1 || !strings.Contains(errb, tc.want) {
			t.Errorf("ci-trust %v = %d %q, want an error with %q", tc.args, code, errb, tc.want)
		}
	}

	// update with flags changes only those fields; -claim replaces every claim.
	c.ok("", "admin", "ci-trust", "update", "example-repo-main", "-claim", "repository=example-org/*", "-read-only=false")
	r = get("example-repo-main")
	if r.ReadOnly || r.TokenLifetime != "30m0s" || r.Audience != "https://registry.example.org" ||
		!maps.Equal(r.Claims, map[string]string{"repository": "example-org/*"}) {
		t.Errorf("after update with flags: %+v", r)
	}
	// update with a file merges: a claim is added, another removed with null.
	c.ok("", "admin", "ci-trust", "update", "example-repo-main", "-f", file("claims.yaml", "claims:\n  ref: refs/tags/*\n"))
	c.ok("", "admin", "ci-trust", "update", "example-repo-main", "-f", file("drop.yaml", "claims:\n  repository: null\ntokenLifetime: 2h\n"))
	r = get("example-repo-main")
	if r.TokenLifetime != "2h0m0s" || !maps.Equal(r.Claims, map[string]string{"ref": "refs/tags/*"}) {
		t.Errorf("after update with files: %+v", r)
	}

	if out := c.ok("", "admin", "ci-trust", "list", "-format", "yaml"); !strings.Contains(out, "name: ado-release") ||
		!strings.Contains(out, "name: example-repo-main") {
		t.Errorf("list as YAML: %s", out)
	}
	c.ok("", "admin", "ci-trust", "delete", "ado-release")
	if code, _, errb := c.run("", "admin", "ci-trust", "get", "ado-release"); code != 1 || !strings.Contains(errb, "404") {
		t.Errorf("get after delete = %d %s", code, errb)
	}
	var list struct{ Rules []rule }
	if err := json.Unmarshal([]byte(c.ok("", "admin", "ci-trust", "list")), &list); err != nil || len(list.Rules) != 1 {
		t.Errorf("list = %+v %v", list, err)
	}
	if out := c.ok("", "admin", "help"); !strings.Contains(out, "ci-trust create") || !strings.Contains(out, "tokens rotate") {
		t.Errorf("help: %s", out)
	}
}

// TestCLIServiceAccountKeys: a member of a service account's owner group creates, lists, rotates and revokes its
// keys; someone outside the group cannot.
func TestCLIServiceAccountKeys(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	adm := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "admin.json")}}
	adm.env["STASHYARD_TOKEN"] = strings.TrimSpace(adm.ok("initial admin password\n", "login", "-url", base, "-print"))
	for _, u := range []string{"dana", "eve"} {
		adm.ok("user password long enough\n", "admin", "users", "create", "-password-stdin", u)
	}
	adm.ok("", "admin", "groups", "put", "-members", "dana", "release-bots")
	adm.ok("", "admin", "users", "create", "-service", "-owner-group", "release-bots", "ci-publisher")
	as := func(user string) cli {
		c := cli{t: t, env: map[string]string{"USER": user, "STASHYARD_URL": base,
			"STASHYARD_CREDENTIALS": filepath.Join(dir, user+".json")}}
		c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("user password long enough\n", "login", "-url", base, "-print"))
		return c
	}
	dana, eve := as("dana"), as("eve")

	type key struct {
		ID           int64
		Owner, Name  string
		Secret       string
		Repositories []string
		ReadOnly     bool
		ExpiresAt    string
	}
	var k key
	out := dana.ok("", "admin", "tokens", "create", "-service-account", "ci-publisher", "-name", "pipeline",
		"-repositories", "libs-release", "-read-only", "-expires-in", "30d")
	if err := json.Unmarshal([]byte(out), &k); err != nil {
		t.Fatal(err)
	}
	if k.Owner != "ci-publisher" || k.Name != "pipeline" || !strings.HasPrefix(k.Secret, "sy_") || !k.ReadOnly ||
		len(k.Repositories) != 1 || k.ExpiresAt == "" {
		t.Errorf("created key = %+v", k)
	}
	var keys struct{ Tokens []key }
	if err := json.Unmarshal([]byte(dana.ok("", "admin", "tokens", "list", "-service-account", "ci-publisher")), &keys); err != nil ||
		len(keys.Tokens) != 1 || keys.Tokens[0].ID != k.ID || keys.Tokens[0].Secret != "" {
		t.Errorf("keys of ci-publisher = %+v %v", keys, err)
	}
	var rotated key
	if err := json.Unmarshal([]byte(dana.ok("", "admin", "tokens", "rotate", strconv.FormatInt(k.ID, 10))), &rotated); err != nil ||
		rotated.Secret == "" || rotated.Secret == k.Secret {
		t.Errorf("rotated = %+v %v", rotated, err)
	}

	for _, tc := range []struct {
		c    cli
		args []string
		want string
	}{
		{eve, []string{"create", "-service-account", "ci-publisher", "-name", "x"}, "403"},
		{eve, []string{"list", "-service-account", "ci-publisher"}, "403"},
		{eve, []string{"rotate", strconv.FormatInt(rotated.ID, 10)}, "404"},
		{eve, []string{"revoke", strconv.FormatInt(rotated.ID, 10)}, "404"},
		{dana, []string{"create"}, "usage"},
		{dana, []string{"create", "-name", "x", "-expires-in", "soon"}, "-expires-in"},
		{dana, []string{"create", "-name", "x", "-expires-in", "30d", "-never-expires"}, "not both"},
		{dana, []string{"list", "-service-account", "ci-publisher", "-owner", "dana"}, "no other filters"},
	} {
		if code, _, errb := tc.c.run("", append([]string{"admin", "tokens"}, tc.args...)...); code != 1 || !strings.Contains(errb, tc.want) {
			t.Errorf("%s: tokens %v = %d %q, want an error with %q", tc.c.env["USER"], tc.args, code, errb, tc.want)
		}
	}

	// Without -service-account, tokens create makes a key of one's own.
	var own key
	if err := json.Unmarshal([]byte(eve.ok("", "admin", "tokens", "create", "-name", "laptop")), &own); err != nil || own.Owner != "eve" {
		t.Errorf("own key = %+v %v", own, err)
	}
	dana.ok("", "admin", "tokens", "revoke", strconv.FormatInt(rotated.ID, 10))
	if err := json.Unmarshal([]byte(adm.ok("", "admin", "tokens", "list", "-service-account", "ci-publisher")), &keys); err != nil ||
		len(keys.Tokens) != 0 {
		t.Errorf("keys after revoke = %+v %v", keys, err)
	}
}
