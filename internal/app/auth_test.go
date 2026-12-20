// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"encoding/csv"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/bcrypt"

	"github.com/infinitedepo/stashyard/internal/config"
)

const userPW = "correct horse battery"

var jsonCT = map[string]string{"Content-Type": "application/json"}

func bearerOf(secret string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + secret}
}

func login(t *testing.T, base, user, pass string) *http.Cookie {
	t.Helper()
	r := do(t, "POST", base+"/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, pass)), jsonCT)
	if r.code != 200 {
		t.Fatalf("login %s: %d %s", user, r.code, r.body)
	}
	for _, c := range (&http.Response{Header: r.hdr}).Cookies() {
		if c.Name == "stashyard_session" {
			return c
		}
	}
	t.Fatal("no session cookie")
	return nil
}

func cookieHdr(c *http.Cookie, csrf bool) map[string]string {
	h := map[string]string{"Cookie": c.Name + "=" + c.Value}
	if csrf {
		h["X-Stashyard-Request"] = "1"
	}
	return h
}

func mustDo(t testing.TB, want int, method, url, body string, hdr map[string]string) resp {
	t.Helper()
	var r resp
	if body == "" {
		r = do(t, method, url, nil, hdr)
	} else {
		r = do(t, method, url, strings.NewReader(body), hdr)
	}
	if r.code != want {
		t.Fatalf("%s %s = %d %s, want %d", method, url, r.code, r.body, want)
	}
	return r
}

// TestSessionsKeysAndDisableAcrossNodes covers sign-in, self-service keys and immediate revocation on every node.
func TestSessionsKeysAndDisableAcrossNodes(t *testing.T) {
	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"dana","password":"`+userPW+`"}`, admin)
	createRepo(t, a, `{"name":"libs","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"libs-deploy","repositories":["libs"],
		"grants":[{"user":"dana","actions":["deploy"]}]}`, admin)

	if r := do(t, "POST", a+"/api/v1/auth/login", strings.NewReader(`{"username":"dana","password":"wrong password"}`), jsonCT); r.code != 401 {
		t.Errorf("wrong password = %d", r.code)
	}
	// A cross-site form (text/plain, no custom header) cannot sign a browser in or out.
	formCT := map[string]string{"Content-Type": "text/plain"}
	mustDo(t, 403, "POST", a+"/api/v1/auth/login", `{"username":"dana","password":"`+userPW+`"}`, formCT)
	mustDo(t, 403, "POST", a+"/api/v1/auth/logout", "", formCT)
	sess := login(t, a, "dana", userPW)
	// The session works on the other node; state changes need the CSRF header.
	var me struct {
		Username, Method string
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", cookieHdr(sess, false)).json(t, &me)
	if me.Username != "dana" || me.Method != "session" {
		t.Errorf("me = %+v", me)
	}
	mustDo(t, 403, "POST", b+"/api/v1/tokens", `{"name":"ci"}`, cookieHdr(sess, false))
	var key struct {
		ID     int64
		Secret string
	}
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"ci","expiresIn":"30d"}`, cookieHdr(sess, true)).json(t, &key)
	if !strings.HasPrefix(key.Secret, "sy_") {
		t.Fatalf("key = %+v", key)
	}
	// The key deploys on the node that did not create it, and only where granted.
	mustDo(t, 201, "PUT", a+"/generic/libs/app/1.0/app.jar", "jar", bearerOf(key.Secret))
	mustDo(t, 200, "GET", b+"/generic/libs/app/1.0/app.jar", "", bearerOf(key.Secret))
	mustDo(t, 403, "DELETE", a+"/generic/libs/app/1.0/app.jar", "", bearerOf(key.Secret))
	mustDo(t, 401, "GET", a+"/generic/libs/app/1.0/app.jar", "", nil)
	// Basic auth with the key as password works for package managers.
	r := do(t, "GET", b+"/generic/libs/app/1.0/app.jar", nil, map[string]string{"Authorization": "Basic " +
		basic("dana", key.Secret)})
	if r.code != 200 {
		t.Errorf("basic auth with key = %d", r.code)
	}
	// So does the bare key (gem push, cargo), but never a bare password.
	mustDo(t, 200, "GET", b+"/generic/libs/app/1.0/app.jar", "", map[string]string{"Authorization": key.Secret})
	mustDo(t, 401, "GET", b+"/generic/libs/app/1.0/app.jar", "", map[string]string{"Authorization": "not-a-key"})
	// Keys cannot exceed the maximum lifetime.
	mustDo(t, 400, "POST", a+"/api/v1/tokens", `{"name":"long","expiresIn":"400d"}`, bearerOf(key.Secret))
	// A key made with a read-only key is read-only too.
	var ro struct{ Secret string }
	mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"ro","readOnly":true}`, bearerOf(key.Secret)).json(t, &ro)
	var child struct{ ReadOnly bool }
	mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"child"}`, bearerOf(ro.Secret)).json(t, &child)
	if !child.ReadOnly {
		t.Error("key created with a read-only key must be read-only")
	}

	// Rotation: the old secret stops working everywhere.
	var rotated struct{ Secret string }
	mustDo(t, 200, "POST", fmt.Sprintf("%s/api/v1/tokens/%d/rotate", b, key.ID), "", bearerOf(key.Secret)).json(t, &rotated)
	mustDo(t, 401, "GET", a+"/generic/libs/app/1.0/app.jar", "", bearerOf(key.Secret))
	mustDo(t, 200, "GET", a+"/generic/libs/app/1.0/app.jar", "", bearerOf(rotated.Secret))

	// Disabling the user stops their session and keys on every node at once.
	mustDo(t, 200, "PATCH", a+"/api/v1/users/dana", `{"disabled":true}`, admin)
	mustDo(t, 401, "GET", b+"/generic/libs/app/1.0/app.jar", "", bearerOf(rotated.Secret))
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", cookieHdr(sess, false))
	mustDo(t, 200, "PATCH", a+"/api/v1/users/dana", `{"disabled":false}`, admin)
	mustDo(t, 200, "GET", b+"/generic/libs/app/1.0/app.jar", "", bearerOf(rotated.Secret))

	// Admins see every key with its last use, and can revoke any of them.
	var all struct {
		Tokens []struct {
			ID         int64
			Owner      string
			LastUsedIP string
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/admin/tokens?owner=dana&q=ci", "", admin).json(t, &all)
	if len(all.Tokens) != 1 || all.Tokens[0].Owner != "dana" {
		t.Fatalf("admin list = %+v", all)
	}
	mustDo(t, 403, "GET", a+"/api/v1/admin/tokens", "", bearerOf(rotated.Secret))
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/tokens/%d", a, all.Tokens[0].ID), "", admin)
	mustDo(t, 401, "GET", b+"/generic/libs/app/1.0/app.jar", "", bearerOf(rotated.Secret))

	// Users list their own keys; a password change needs the current password and a session, not a key.
	var mine struct{ Tokens []struct{ Name string } }
	mustDo(t, 200, "GET", a+"/api/v1/tokens", "", bearerOf(ro.Secret)).json(t, &mine)
	if len(mine.Tokens) != 2 {
		t.Errorf("my tokens = %+v", mine)
	}
	sess = login(t, b, "dana", userPW)
	mustDo(t, 403, "POST", a+"/api/v1/auth/password", `{"current":"`+userPW+`","new":"a brand new password"}`, bearerOf(ro.Secret))
	mustDo(t, 403, "POST", a+"/api/v1/auth/password", `{"current":"wrong","new":"a brand new password"}`, cookieHdr(sess, true))
	mustDo(t, 204, "POST", a+"/api/v1/auth/password", `{"current":"`+userPW+`","new":"a brand new password"}`, cookieHdr(sess, true))
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", cookieHdr(sess, false)) // other sessions end
	// The change revoked dana's keys too (TestPasswordRevokesKeys).
	mustDo(t, 401, "PUT", a+"/api/v1/users/dana/password", `{"password":"`+userPW+`"}`, bearerOf(ro.Secret))
	mustDo(t, 204, "PUT", a+"/api/v1/users/dana/password", `{"password":"`+userPW+`"}`, admin)

	// Logout ends the session.
	sess = login(t, b, "dana", userPW)
	mustDo(t, 204, "POST", a+"/api/v1/auth/logout", "", cookieHdr(sess, true))
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", cookieHdr(sess, false))

	// The audit log recorded it all, and exports as CSV.
	var log struct {
		Entries []struct{ Actor, Action, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?limit=1000", "", admin).json(t, &log)
	var actions []string
	for _, e := range log.Entries {
		actions = append(actions, e.Action)
	}
	for _, want := range []string{"user.create", "permission.create", "login", "token.create", "artifact.upload",
		"token.rotate", "user.disable", "user.enable", "token.revoke", "logout"} {
		if !slices.Contains(actions, want) {
			t.Errorf("audit log lacks %s: %v", want, actions)
		}
	}
	r = mustDo(t, 200, "GET", a+"/api/v1/audit?format=csv&action=token", "", admin)
	rows, err := csv.NewReader(strings.NewReader(string(r.body))).ReadAll()
	if err != nil || len(rows) < 4 || rows[0][3] != "action" {
		t.Errorf("csv export: %v %v", err, rows)
	}
	mustDo(t, 403, "GET", a+"/api/v1/audit", "", cookieHdr(login(t, b, "dana", userPW), false))
	r = mustDo(t, 200, "GET", a+"/api/v1/audit?format=jsonl&actor=dana", "", admin)
	if lines := strings.Count(string(r.body), "\n"); lines < 3 {
		t.Errorf("jsonl export has %d lines", lines)
	}
	mustDo(t, 400, "GET", a+"/api/v1/audit?format=xml", "", admin)
	mustDo(t, 400, "GET", a+"/api/v1/audit?since=yesterday", "", admin)
}

// quickPasswords stores users' password (userPW) hashed at bcrypt's minimum cost. Every basic-auth request runs
// bcrypt with the stored hash's cost, about half a second at the default cost under the race detector; tests that
// send hundreds of such requests use this. The request still goes through the same sign-in path.
func quickPasswords(t testing.TB, nd *node, users ...string) {
	t.Helper()
	h, err := bcrypt.GenerateFromPassword([]byte(userPW), bcrypt.MinCost)
	if err != nil {
		t.Fatal(err)
	}
	tag, err := nd.app.Pool.Exec(context.Background(), "UPDATE users SET password_hash = $1 WHERE username = ANY($2)", string(h), users)
	if err != nil {
		t.Fatal(err)
	}
	if tag.RowsAffected() != int64(len(users)) {
		t.Fatalf("quickPasswords updated %d users, want %d", tag.RowsAffected(), len(users))
	}
}

func basic(user, pass string) string {
	r, _ := http.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth(user, pass)
	return strings.TrimPrefix(r.Header.Get("Authorization"), "Basic ")
}

func TestPermissionTargetsGroupsAndServiceAccounts(t *testing.T) {
	n := cluster(t, 1)[0]
	u := n.url
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"frank","password":"`+userPW+`"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/groups", `{"name":"team-a","members":["erin"]}`, admin)
	mustDo(t, 400, "POST", u+"/api/v1/groups", `{"name":"bad","members":["ghost"]}`, admin)
	mustDo(t, 401, "POST", u+"/api/v1/groups", `{"name":"x"}`, bearerOf("nope"))
	createRepo(t, u, `{"name":"shared","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"team-a","repositories":["shared"],"paths":["team-a/**"],
		"grants":[{"group":"team-a","actions":["deploy","delete"]}]}`, admin)
	mustDo(t, 400, "POST", u+"/api/v1/permissions", `{"name":"bad","repositories":["*"],"grants":[{"user":"erin","actions":["fly"]}]}`, admin)
	var targets struct{ Permissions []struct{ Name string } }
	mustDo(t, 200, "GET", u+"/api/v1/permissions", "", admin).json(t, &targets)
	// team-a, and default-builds from the migration (ADR 0022).
	if len(targets.Permissions) != 2 || targets.Permissions[0].Name != "default-builds" ||
		targets.Permissions[1].Name != "team-a" {
		t.Errorf("targets = %+v", targets)
	}
	mustDo(t, 200, "PUT", u+"/api/v1/permissions/team-a", `{"repositories":["shared"],"paths":["team-a/**"],
		"grants":[{"group":"team-a","actions":["deploy","delete"]}]}`, admin)
	mustDo(t, 400, "PUT", u+"/api/v1/permissions/team-a", `{"name":"renamed","repositories":["shared"]}`, admin)
	mustDo(t, 404, "PUT", u+"/api/v1/permissions/missing", `{"repositories":["shared"]}`, admin)

	erin := bearerOf(newKey(t, u, "erin"))
	frank := bearerOf(newKey(t, u, "frank"))
	mustDo(t, 201, "PUT", u+"/generic/shared/team-a/tool.bin", "a", erin)
	mustDo(t, 403, "PUT", u+"/generic/shared/team-b/tool.bin", "b", erin)
	mustDo(t, 201, "PUT", u+"/generic/shared/team-b/tool.bin", "b", admin)
	mustDo(t, 403, "GET", u+"/generic/shared/team-a/tool.bin", "", frank)

	// Listing hides paths the caller cannot read.
	var list struct{ Artifacts []struct{ Path string } }
	mustDo(t, 200, "GET", u+"/api/v1/repositories/shared/artifacts", "", erin).json(t, &list)
	if len(list.Artifacts) != 1 || list.Artifacts[0].Path != "team-a/tool.bin" {
		t.Errorf("erin sees %+v", list.Artifacts)
	}
	var repos struct{ Repositories []struct{ Name string } }
	mustDo(t, 200, "GET", u+"/api/v1/repositories", "", frank).json(t, &repos)
	if len(repos.Repositories) != 0 {
		t.Errorf("frank sees repositories %+v", repos)
	}

	// "What can this user do" explains the grant.
	var view struct {
		Repositories []struct {
			Repository string
			Actions    []string
			Reasons    []struct{ Target, Via string }
		}
	}
	mustDo(t, 200, "GET", u+"/api/v1/users/erin/permissions", "", erin).json(t, &view)
	if len(view.Repositories) != 1 || view.Repositories[0].Reasons[0].Via != "group:team-a" ||
		!slices.Equal(view.Repositories[0].Actions, []string{"read", "deploy", "delete"}) {
		t.Errorf("permissions view = %+v", view)
	}
	mustDo(t, 403, "GET", u+"/api/v1/users/erin/permissions", "", frank)

	// Service accounts: owned by a group whose members manage their keys.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"builder","kind":"service","ownerGroup":"team-a"}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"builder","repositories":["shared"],
		"grants":[{"user":"builder","actions":["read"]}]}`, admin)
	var saKey struct {
		ID     int64
		Secret string
	}
	mustDo(t, 201, "POST", u+"/api/v1/tokens", `{"name":"pipeline","serviceAccount":"builder"}`, erin).json(t, &saKey)
	mustDo(t, 403, "POST", u+"/api/v1/tokens", `{"name":"pipeline","serviceAccount":"builder"}`, frank)
	mustDo(t, 200, "GET", u+"/generic/shared/team-b/tool.bin", "", bearerOf(saKey.Secret))
	// Members of the owner group see the account on their /auth/me, list its keys and rotate them; others do not.
	var mine struct{ ServiceAccounts []string }
	mustDo(t, 200, "GET", u+"/api/v1/auth/me", "", erin).json(t, &mine)
	if !slices.Equal(mine.ServiceAccounts, []string{"builder"}) {
		t.Errorf("erin's service accounts = %v", mine.ServiceAccounts)
	}
	mustDo(t, 200, "GET", u+"/api/v1/auth/me", "", frank).json(t, &mine)
	if len(mine.ServiceAccounts) != 0 {
		t.Errorf("frank's service accounts = %v", mine.ServiceAccounts)
	}
	mustDo(t, 200, "GET", u+"/api/v1/auth/me", "", admin).json(t, &mine)
	if !slices.Equal(mine.ServiceAccounts, []string{"builder"}) {
		t.Errorf("the admin's service accounts = %v", mine.ServiceAccounts)
	}
	var saKeys struct{ Tokens []struct{ ID int64 } }
	mustDo(t, 200, "GET", u+"/api/v1/tokens?serviceAccount=builder", "", erin).json(t, &saKeys)
	if len(saKeys.Tokens) != 1 || saKeys.Tokens[0].ID != saKey.ID {
		t.Errorf("builder's keys = %+v", saKeys)
	}
	mustDo(t, 403, "GET", u+"/api/v1/tokens?serviceAccount=builder", "", frank)
	mustDo(t, 400, "GET", u+"/api/v1/tokens?serviceAccount=erin", "", erin)
	mustDo(t, 404, "POST", fmt.Sprintf("%s/api/v1/tokens/%d/rotate", u, saKey.ID), "", frank)
	oldSecret := saKey.Secret
	mustDo(t, 200, "POST", fmt.Sprintf("%s/api/v1/tokens/%d/rotate", u, saKey.ID), "", erin).json(t, &saKey)
	mustDo(t, 401, "GET", u+"/generic/shared/team-b/tool.bin", "", bearerOf(oldSecret))
	mustDo(t, 200, "GET", u+"/generic/shared/team-b/tool.bin", "", bearerOf(saKey.Secret))
	mustDo(t, 404, "DELETE", fmt.Sprintf("%s/api/v1/tokens/%d", u, saKey.ID), "", frank)
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/tokens/%d", u, saKey.ID), "", erin)
	mustDo(t, 409, "DELETE", u+"/api/v1/groups/team-a", "", admin)

	// Keyless CI trust rules are admin-managed; untrusted CI tokens get nothing.
	rule := `{"issuer":"https://ci.example.org","audience":"stashyard","claims":{"repository":"example-org/example-repo"},
		"serviceAccount":"builder","repositories":["shared"],"readOnly":true}`
	mustDo(t, 403, "PUT", u+"/api/v1/ci-trust/main", rule, erin)
	mustDo(t, 200, "PUT", u+"/api/v1/ci-trust/main", rule, admin)
	mustDo(t, 400, "PUT", u+"/api/v1/ci-trust/main", `{"issuer":"https://ci.example.org","audience":"x","serviceAccount":"builder"}`, admin)
	var rules struct {
		Rules []struct{ Name, ServiceAccount string }
	}
	mustDo(t, 200, "GET", u+"/api/v1/ci-trust", "", admin).json(t, &rules)
	if len(rules.Rules) != 1 || rules.Rules[0].ServiceAccount != "builder" {
		t.Errorf("rules = %+v", rules)
	}
	mustDo(t, 200, "GET", u+"/api/v1/ci-trust/main", "", admin)
	mustDo(t, 401, "POST", u+"/api/v1/auth/ci/token", `{"token":"not-a-jwt"}`, nil)
	mustDo(t, 204, "DELETE", u+"/api/v1/ci-trust/main", "", admin)
	mustDo(t, 404, "GET", u+"/api/v1/ci-trust/main", "", admin)

	// Anonymous read is a per-repository switch.
	mustDo(t, 401, "GET", u+"/generic/shared/team-b/tool.bin", "", nil)
	mustDo(t, 200, "PUT", u+"/api/v1/repositories/shared", `{"anonymousRead":true}`, admin)
	mustDo(t, 200, "GET", u+"/generic/shared/team-b/tool.bin", "", nil)

	// The last enabled admin cannot be removed.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"root","password":"`+userPW+`","admin":true}`, admin)
	mustDo(t, 400, "PATCH", u+"/api/v1/users/root", `{"admin":false}`, admin)
	mustDo(t, 400, "DELETE", u+"/api/v1/users/root", "", admin)
	mustDo(t, 204, "DELETE", u+"/api/v1/users/frank", "", admin)
	mustDo(t, 401, "GET", u+"/api/v1/auth/me", "", frank)
}

func newKey(t *testing.T, base, user string) string {
	t.Helper()
	sess := login(t, base, user, userPW)
	var k struct{ Secret string }
	mustDo(t, 201, "POST", base+"/api/v1/tokens", `{"name":"test"}`, cookieHdr(sess, true)).json(t, &k)
	return k.Secret
}

func TestInitialAdminAndConfigAsCode(t *testing.T) {
	file := filepath.Join(t.TempDir(), "stashyard-config.yaml")
	doc := `
groups:
  - name: developers
    externalNames: [idp-developers]
serviceAccounts:
  - name: ci-bot
    ownerGroup: developers
repositories:
  - name: libs
    format: generic
    kind: local
  - name: all
    format: generic
    kind: virtual
    virtual: {members: [libs]}
permissions:
  - name: dev
    repositories: ["libs", "all"]
    grants:
      - group: developers
        actions: [read, deploy]
`
	if err := os.WriteFile(file, []byte(doc), 0o600); err != nil {
		t.Fatal(err)
	}
	nodes := clusterWith(t, 2, func(c *config.Config) {
		c.Auth.BootstrapToken = ""
		c.Auth.InitialAdmin.Password = userPW
		c.Apply.File = file
	})
	u := nodes[1].url
	adminKey := bearerOf(newKey(t, u, "admin"))
	var g struct{ ExternalNames []string }
	mustDo(t, 200, "GET", u+"/api/v1/groups/developers", "", adminKey).json(t, &g)
	if !slices.Equal(g.ExternalNames, []string{"idp-developers"}) {
		t.Errorf("group = %+v", g)
	}
	mustDo(t, 200, "GET", u+"/api/v1/repositories/all", "", adminKey)
	mustDo(t, 200, "GET", u+"/api/v1/permissions/dev", "", adminKey)

	// Applying again through the API updates in place; unknown fields are rejected.
	var res struct{ Created, Updated []string }
	mustDo(t, 200, "POST", u+"/api/v1/system/apply", doc+"\n  - name: extra\n    repositories: [\"*\"]\n", adminKey).json(t, &res)
	if !slices.Contains(res.Created, "permission/extra") || !slices.Contains(res.Updated, "repository/libs") {
		t.Errorf("apply result = %+v", res)
	}
	mustDo(t, 400, "POST", u+"/api/v1/system/apply", "groups:\n  - name: x\n    colour: blue\n", adminKey)
	mustDo(t, 401, "POST", u+"/api/v1/system/apply", doc, nil)

	// Without a bootstrap token, the old static credential no longer works.
	mustDo(t, 401, "GET", u+"/api/v1/users", "", admin)
	var providers struct {
		Local     bool
		Providers []any
	}
	mustDo(t, 200, "GET", u+"/api/v1/auth/providers", "", nil).json(t, &providers)
	if !providers.Local || len(providers.Providers) != 0 {
		t.Errorf("providers = %+v", providers)
	}
}

// TestVirtualRespectsMemberPermissions: a virtual repository never serves files from members the caller cannot read.
func TestVirtualRespectsMemberPermissions(t *testing.T) {
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"private","format":"generic","kind":"local"}`)
	createRepo(t, a, `{"name":"open","format":"generic","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"pub","format":"generic","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["private","open"]}}`)
	mustDo(t, 201, "PUT", a+"/generic/private/secret.txt", "secret", admin)
	mustDo(t, 201, "PUT", a+"/generic/open/shared.txt", "shared", admin)
	mustDo(t, 201, "PUT", a+"/generic/private/shared.txt", "private copy", admin)

	mustDo(t, 404, "GET", a+"/generic/pub/secret.txt", "", nil)
	if r := mustDo(t, 200, "GET", a+"/generic/pub/shared.txt", "", nil); string(r.body) != "shared" {
		t.Errorf("anonymous got %q, want the open member's copy", r.body)
	}
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	mustDo(t, 404, "GET", a+"/generic/pub/secret.txt", "", map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"private-read","repositories":["private"],
		"grants":[{"user":"erin","actions":["read"]}]}`, admin)
	mustDo(t, 200, "GET", a+"/generic/pub/secret.txt", "", map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
}

// TestRestrictedKeysCannotManageOtherKeys: a scoped or read-only key can neither rotate nor revoke its owner's
// other keys (rotating a broader key would hand out its new secret).
func TestRestrictedKeysCannotManageOtherKeys(t *testing.T) {
	a := cluster(t, 1)[0].url
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"fred","password":"`+userPW+`"}`, admin)
	sess := login(t, a, "fred", userPW)
	type key struct {
		ID     int64
		Secret string
	}
	mk := func(body string) key {
		var k key
		mustDo(t, 201, "POST", a+"/api/v1/tokens", body, cookieHdr(sess, true)).json(t, &k)
		return k
	}
	full, scoped, ro := mk(`{"name":"full"}`), mk(`{"name":"scoped","repositories":["libs"]}`), mk(`{"name":"ro","readOnly":true}`)
	rotate := func(id int64) string { return fmt.Sprintf("%s/api/v1/tokens/%d/rotate", a, id) }
	revoke := func(id int64) string { return fmt.Sprintf("%s/api/v1/tokens/%d", a, id) }

	mustDo(t, 403, "POST", rotate(full.ID), "", bearerOf(scoped.Secret))
	mustDo(t, 403, "POST", rotate(full.ID), "", bearerOf(ro.Secret))
	mustDo(t, 403, "DELETE", revoke(full.ID), "", bearerOf(scoped.Secret))
	mustDo(t, 403, "DELETE", revoke(full.ID), "", bearerOf(ro.Secret))
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", bearerOf(full.Secret))

	// A scoped key may rotate itself (same scope); any key may revoke itself; an unrestricted key manages others.
	var again key
	mustDo(t, 200, "POST", rotate(scoped.ID), "", bearerOf(scoped.Secret)).json(t, &again)
	mustDo(t, 204, "DELETE", revoke(ro.ID), "", bearerOf(ro.Secret))
	mustDo(t, 204, "DELETE", revoke(again.ID), "", bearerOf(full.Secret))
}

// TestPasswordRevokesKeys: an admin's password reset and a user's own password change revoke the user's API keys
// with their sessions, unless the request says revokeKeys: false; other users' keys are untouched.
func TestPasswordRevokesKeys(t *testing.T) {
	a := clusterWith(t, 1, nil)[0].url
	for _, u := range []string{"dana", "erin"} {
		mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"`+u+`","password":"`+userPW+`"}`, admin)
	}
	key := func(user, pw string) map[string]string {
		t.Helper()
		var k struct{ Secret string }
		mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"k"}`, cookieHdr(login(t, a, user, pw), true)).json(t, &k)
		return bearerOf(k.Secret)
	}
	erin := key("erin", userPW)
	const other = "another long password"

	// An admin's reset revokes them by default.
	dana := key("dana", userPW)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", dana)
	mustDo(t, 204, "PUT", a+"/api/v1/users/dana/password", `{"password":"`+other+`"}`, admin)
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", dana)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", erin)

	// revokeKeys: false keeps them.
	dana = key("dana", other)
	mustDo(t, 204, "PUT", a+"/api/v1/users/dana/password", `{"password":"`+userPW+`","revokeKeys":false}`, admin)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", dana)

	// The user's own change revokes them by default, and keeps them on request.
	mustDo(t, 204, "POST", a+"/api/v1/auth/password", `{"current":"`+userPW+`","new":"`+other+`","revokeKeys":false}`,
		cookieHdr(login(t, a, "dana", userPW), true))
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", dana)
	mustDo(t, 204, "POST", a+"/api/v1/auth/password", `{"current":"`+other+`","new":"`+userPW+`"}`,
		cookieHdr(login(t, a, "dana", other), true))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", dana)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", erin)

	// The audit log says how many went.
	var log struct {
		Entries []struct {
			Action, Target string
			Details        map[string]any
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=user.password", "", admin).json(t, &log)
	var counts []string
	for _, e := range log.Entries {
		counts = append(counts, fmt.Sprint(e.Details["keysRevoked"]))
	}
	slices.Sort(counts)
	if strings.Join(counts, ",") != "0,0,1,1" {
		t.Errorf("keysRevoked in the audit log = %v", counts)
	}
}

// TestSecurityHeadersServed: the API, a format's path, a probe and the portal all answer with nosniff; with an
// https server.publicURL, with HSTS too, and with a plain http one (served over http), without it.
func TestSecurityHeadersServed(t *testing.T) {
	for publicURL, hsts := range map[string]string{"https://registry.example.org": "max-age=31536000; includeSubDomains",
		"": ""} {
		a := clusterWith(t, 1, func(c *config.Config) { c.Server.PublicURL = publicURL })[0].url
		for _, p := range []string{"/api/v1/auth/me", "/generic/none/x", "/healthz", "/ui/"} {
			r := do(t, "GET", a+p, nil, nil)
			if r.hdr.Get("X-Content-Type-Options") != "nosniff" || r.hdr.Get("Strict-Transport-Security") != hsts {
				t.Errorf("publicURL %q, %s (%d): headers %v", publicURL, p, r.code, r.hdr)
			}
		}
	}
}
