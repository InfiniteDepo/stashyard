// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/sso"
)

// withSCIMProvider configures an OIDC provider, corp, for SCIM tokens to be bound to. Its issuer is never
// contacted: nobody signs in through it here.
func withSCIMProvider(mod func(*config.Config)) func(*config.Config) {
	return func(c *config.Config) {
		c.Server.PublicURL = "https://registry.example.org"
		c.Auth.OIDC = []sso.OIDCConfig{{Name: "corp", Issuer: "https://idp.example.org", ClientID: "stashyard",
			ClientSecret: "client-secret"}}
		if mod != nil {
			mod(c)
		}
	}
}

// scimToken creates a SCIM token for corp through the admin API.
func scimToken(t *testing.T, base string) string {
	t.Helper()
	var tok struct {
		ID     int64
		Secret string
	}
	mustDo(t, 201, "POST", base+"/api/v1/scim/tokens", `{"provider":"corp","name":"directory"}`, admin).json(t, &tok)
	if !strings.HasPrefix(tok.Secret, iam.SCIMTokenPrefix) {
		t.Fatalf("token = %+v", tok)
	}
	return tok.Secret
}

func scimHdr(secret string) map[string]string {
	return map[string]string{"Authorization": "Bearer " + secret, "Content-Type": "application/scim+json"}
}

// scimUser provisions a user through SCIM and returns their id.
func scimUser(t *testing.T, base, secret, userName string) int64 {
	t.Helper()
	var u struct{ ID string }
	mustDo(t, 201, "POST", base+"/scim/v2/Users", `{"schemas":["urn:ietf:params:scim:schemas:core:2.0:User"],
		"userName":"`+userName+`","active":true}`, scimHdr(secret)).json(t, &u)
	id, err := strconv.ParseInt(u.ID, 10, 64)
	if err != nil {
		t.Fatal(err)
	}
	return id
}

func setActive(t *testing.T, base, secret string, id int64, active string) {
	t.Helper()
	mustDo(t, 200, "PATCH", fmt.Sprintf("%s/scim/v2/Users/%d", base, id), `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"active","value":"`+active+`"}]}`, scimHdr(secret))
}

// credentials gives a SCIM user, who has no password, an API key and a portal session.
func credentials(t *testing.T, nd *node, id int64) (key, session string) {
	t.Helper()
	ctx := context.Background()
	key, _, err := nd.app.IAM.CreateToken(ctx, id, iam.NewToken{Name: "ci"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	session, _, err = nd.app.IAM.CreateSession(ctx, id, time.Hour, "192.0.2.10", "test")
	if err != nil {
		t.Fatal(err)
	}
	return key, session
}

func sessionHdr(secret string) map[string]string {
	return map[string]string{"Cookie": "stashyard_session=" + secret}
}

// TestSCIMAuthMatrix checks the SCIM token's side of the authorization matrix: it is accepted on every /scim/v2
// route and nowhere else, and no other credential is accepted on /scim/v2 (TestAuthMatrix checks the rest).
func TestSCIMAuthMatrix(t *testing.T) {
	nd := clusterWith(t, 1, withSCIMProvider(nil))[0]
	a := nd.url
	secret := scimToken(t, a)
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"plain","password":"`+userPW+`","admin":true}`, admin)
	adminKey := newKey(t, a, "plain")
	sess := login(t, a, "plain", userPW)
	uid := scimUser(t, a, secret, "matrix@example.com")
	var grp struct{ ID string }
	mustDo(t, 201, "POST", a+"/scim/v2/Groups", `{"displayName":"Matrix"}`, scimHdr(secret)).json(t, &grp)

	others := map[string]map[string]string{
		"anonymous":       nil,
		"bootstrap token": admin,
		"admin API key":   bearerOf(adminKey),
		"admin session":   cookieHdr(sess, true),
		"admin password":  {"Authorization": "Basic " + basic("plain", userPW)},
		"basic SCIM":      {"Authorization": "Basic " + basic("scim", secret)},
	}
	n := 0
	for pattern, row := range routeMatrix {
		if row.class != scimOnly {
			continue
		}
		n++
		method, path, ok := strings.Cut(pattern, " ")
		if !ok {
			method, path = "GET", pattern
		}
		if row.path != "" {
			path = row.path
		}
		if strings.HasPrefix(path, "/scim/v2/Groups/") {
			path = strings.ReplaceAll(path, "{id}", grp.ID)
		}
		path = strings.ReplaceAll(path, "{id}", strconv.FormatInt(uid, 10))
		body := row.body
		if method == "DELETE" || body == "" {
			body = "{}"
		}
		for name, hdr := range others {
			if r := do(t, method, a+path, strings.NewReader(body), hdr); r.code != 401 {
				t.Errorf("%s %s with %s: %d, want 401", method, path, name, r.code)
			}
		}
		// Deletions last: they would remove the fixtures.
		if method == "DELETE" {
			continue
		}
		r := do(t, method, a+path, strings.NewReader(body), scimHdr(secret))
		if path == "/scim/v2/Bulk" {
			if r.code != 404 {
				t.Errorf("%s %s with the SCIM token: %d, want 404", method, path, r.code)
			}
		} else if r.code < 200 || r.code > 299 {
			t.Errorf("%s %s with the SCIM token: %d %s, want 2xx", method, path, r.code, r.body)
		}
	}
	if n < 15 {
		t.Fatalf("only %d SCIM routes in the matrix", n)
	}
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/scim/v2/Groups/%s", a, grp.ID), "", scimHdr(secret))
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/scim/v2/Users/%d", a, uid), "", scimHdr(secret))

	// The SCIM token is refused everywhere else, however it is presented.
	for _, p := range []string{"/api/v1/auth/me", "/api/v1/users", "/api/v1/scim/tokens", "/api/v1/tokens",
		"/api/v1/audit"} {
		for _, hdr := range []map[string]string{bearerOf(secret), {"Authorization": "Basic " + basic("x", secret)},
			{"Authorization": secret}} {
			if r := do(t, "GET", a+p, nil, hdr); r.code != 401 {
				t.Errorf("GET %s with the SCIM token: %d, want 401", p, r.code)
			}
		}
	}
	// SCIM token management is for administrators only.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"nobody","password":"`+userPW+`"}`, admin)
	mustDo(t, 403, "GET", a+"/api/v1/scim/tokens", "", map[string]string{"Authorization": "Basic " + basic("nobody", userPW)})
	// A token for a provider that is not configured cannot be made.
	mustDo(t, 400, "POST", a+"/api/v1/scim/tokens", `{"provider":"ghost"}`, admin)
	// The token list shows hints, never secrets; deleting the token ends it at once.
	var list struct {
		Tokens []struct {
			ID         int64
			Provider   string
			Hint       string
			LastUsedAt *time.Time
		}
	}
	r := mustDo(t, 200, "GET", a+"/api/v1/scim/tokens", "", admin)
	r.json(t, &list)
	if strings.Contains(string(r.body), secret) || len(list.Tokens) != 1 || list.Tokens[0].Provider != "corp" ||
		list.Tokens[0].LastUsedAt == nil {
		t.Fatalf("tokens = %s", r.body)
	}
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/api/v1/scim/tokens/%d", a, list.Tokens[0].ID), "", admin)
	mustDo(t, 401, "GET", a+"/scim/v2/Users", "", scimHdr(secret))
}

// TestSCIMDeprovisionAcrossNodes checks that active=false on one node stops the user's key and session on the
// other at once, that active=true restores them, that DELETE revokes them for good, and that the cluster-wide job
// revokes keys left disabled too long.
func TestSCIMDeprovisionAcrossNodes(t *testing.T) {
	nodes := clusterWith(t, 2, withSCIMProvider(func(c *config.Config) {
		c.Auth.SCIM.RevokeDisabledAfter = iam.Duration(time.Hour)
	}))
	a, b := nodes[0].url, nodes[1].url
	secret := scimToken(t, a)
	id := scimUser(t, a, secret, "Dana.Scully+ops@Example.com")
	key, session := credentials(t, nodes[0], id)
	var me struct{ Username string }
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", bearerOf(key)).json(t, &me)
	if me.Username != "dana.scully+ops@example.com" {
		t.Fatalf("me = %+v", me)
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", sessionHdr(session))

	setActive(t, a, secret, id, "False")
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", bearerOf(key))
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", sessionHdr(session))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	var u struct {
		Disabled bool
		SCIM     *struct{ Provider string }
	}
	mustDo(t, 200, "GET", b+"/api/v1/users/dana.scully%2Bops@example.com", "", admin).json(t, &u)
	if !u.Disabled || u.SCIM == nil || u.SCIM.Provider != "corp" {
		t.Fatalf("user = %+v", u)
	}

	// active=true restores the key (sessions ended for good).
	setActive(t, b, secret, id, "True")
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", sessionHdr(session))

	// A key disabled for longer than revokeDisabledAfter is revoked by the scheduled job, run by one node.
	setActive(t, a, secret, id, "False")
	ctx := context.Background()
	pool := nodes[0].app.Pool
	if _, err := pool.Exec(ctx, "UPDATE tokens SET disabled_at = now() - interval '2 hours' WHERE user_id = $1", id); err != nil {
		t.Fatal(err)
	}
	if _, _, err := jobs.Enqueue(ctx, pool, "scim.revoke-disabled-keys", struct{}{}, jobs.EnqueueOptions{}); err != nil {
		t.Fatal(err)
	}
	for _, nd := range nodes {
		nd.app.Queue.Kick()
	}
	// Wait for the job's audit entry, which commits with the revocation: the job is done with the key then.
	deadline := time.Now().Add(30 * time.Second)
	for {
		var audit struct {
			Entries []struct{ Actor, Action, Target string }
		}
		mustDo(t, 200, "GET", a+"/api/v1/audit?action=token.revoke", "", admin).json(t, &audit)
		if slices.ContainsFunc(audit.Entries, func(e struct{ Actor, Action, Target string }) bool {
			return e.Actor == "system" && e.Target == "dana.scully+ops@example.com"
		}) {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("no audit entry for the revoked key: %+v", audit.Entries)
		}
		time.Sleep(100 * time.Millisecond)
	}
	var n int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM tokens WHERE user_id = $1", id).Scan(&n); err != nil || n != 0 {
		t.Fatalf("keys left after the revocation: %d %v", n, err)
	}
	setActive(t, a, secret, id, "True")
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", bearerOf(key))

	// DELETE revokes everything; provisioning the user again does not bring their credentials back.
	key2, session2 := credentials(t, nodes[1], id)
	mustDo(t, 204, "DELETE", fmt.Sprintf("%s/scim/v2/Users/%d", b, id), "", scimHdr(secret))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key2))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", sessionHdr(session2))
	if again := scimUser(t, a, secret, "dana.scully+ops@example.com"); again != id {
		t.Errorf("provisioning again made user %d, want %d restored", again, id)
	}
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", bearerOf(key2))
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", sessionHdr(session2))
}

// TestSCIMDisabledStaysDisabledUnderConfigAsCode checks that applying configuration as code does not enable a user
// SCIM disabled, while an admin can.
func TestSCIMDisabledStaysDisabledUnderConfigAsCode(t *testing.T) {
	nd := clusterWith(t, 1, withSCIMProvider(nil))[0]
	a := nd.url
	doc := "users:\n  - username: fox@example.com\n    source: oidc:corp\n    externalId: sub-fox\n    displayName: Fox\n" +
		"groups:\n  - name: developers\n    members: [fox@example.com]\n    scim: {provider: corp, displayName: Developers}\n"
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", doc, admin)
	secret := scimToken(t, a)
	// SCIM adopts the user who already exists under its provider (matched by username here).
	id := scimUser(t, a, secret, "Fox@example.com")
	key, _ := credentials(t, nd, id)

	// The document maps developers to the provider's SCIM group, which the provider finds by its displayName and
	// manages the SCIM members of, apart from the document's own members.
	var found struct {
		TotalResults int
		Resources    []struct{ ID string }
	}
	mustDo(t, 200, "GET", a+`/scim/v2/Groups?filter=displayName%20eq%20%22developers%22`, "", scimHdr(secret)).json(t, &found)
	if found.TotalResults != 1 {
		t.Fatalf("SCIM groups = %+v", found)
	}
	mustDo(t, 204, "PATCH", a+"/scim/v2/Groups/"+found.Resources[0].ID, `{"Operations":[{"op":"add","path":"members",
		"value":[{"value":"`+strconv.FormatInt(id, 10)+`"}]}]}`, scimHdr(secret))
	var g struct {
		Members, SCIMMembers []string
		SCIM                 struct{ Provider, DisplayName string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/groups/developers", "", admin).json(t, &g)
	if !slices.Equal(g.Members, []string{"fox@example.com"}) || !slices.Equal(g.SCIMMembers, []string{"fox@example.com"}) ||
		g.SCIM.Provider != "corp" {
		t.Fatalf("group = %+v", g)
	}
	setActive(t, a, secret, id, "False")

	var res struct {
		Updated  []string
		Warnings []string
	}
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", doc, admin).json(t, &res)
	if len(res.Warnings) != 1 || !strings.Contains(res.Warnings[0], "SCIM provider corp disabled") {
		t.Errorf("apply result = %+v", res)
	}
	var u struct{ Disabled bool }
	mustDo(t, 200, "GET", a+"/api/v1/users/fox@example.com", "", admin).json(t, &u)
	if !u.Disabled {
		t.Fatal("configuration as code enabled a user SCIM disabled")
	}
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	var audit struct {
		Entries []struct{ Action, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=user.enable-refused", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "fox@example.com" {
		t.Errorf("audit = %+v", audit.Entries)
	}
	// An admin decides otherwise: the user and their keys work again, and SCIM's mark is gone.
	mustDo(t, 200, "PATCH", a+"/api/v1/users/fox@example.com", `{"disabled":false}`, admin)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	var again struct{ Warnings []string }
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", doc, admin).json(t, &again)
	if len(again.Warnings) != 0 {
		t.Errorf("warnings after an admin enabled the user: %v", again.Warnings)
	}
	// Applying again keeps the mapping and the SCIM members.
	mustDo(t, 200, "GET", a+"/api/v1/groups/developers", "", admin).json(t, &g)
	if !slices.Equal(g.SCIMMembers, []string{"fox@example.com"}) || g.SCIM.Provider != "corp" {
		t.Errorf("group after applying again = %+v", g)
	}
}

// TestSCIMUsersStaySubjectToInactivityLimit checks that SCIM changes do not count as the identity provider vouching
// for a user: only a sign-in (or a refresh or a directory sync) does, so auth.tokens.ssoInactivityLimit still stops
// the keys of a provisioned user who never signs in.
func TestSCIMUsersStaySubjectToInactivityLimit(t *testing.T) {
	nd := clusterWith(t, 1, withSCIMProvider(func(c *config.Config) {
		c.Auth.Tokens.SSOInactivityLimit = time.Hour
	}))[0]
	a := nd.url
	secret := scimToken(t, a)
	id := scimUser(t, a, secret, "mulder@example.com")
	key, _ := credentials(t, nd, id)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	if _, err := nd.app.Pool.Exec(context.Background(), `UPDATE users SET created_at = now() - interval '2 hours'
		WHERE id = $1`, id); err != nil {
		t.Fatal(err)
	}
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
	// Every kind of SCIM update leaves the key blocked.
	setActive(t, a, secret, id, "True")
	mustDo(t, 200, "PUT", fmt.Sprintf("%s/scim/v2/Users/%d", a, id), `{"userName":"mulder@example.com","displayName":"Fox Mulder",
		"active":true}`, scimHdr(secret))
	mustDo(t, 401, "GET", a+"/api/v1/auth/me", "", bearerOf(key))
}

// TestSCIMKeepsTheLastAdmin: SCIM cannot disable or delete the last enabled admin (only the bootstrap token could
// repair that); the refusal is a 400 the identity provider reports, and is audited. With another admin, it can.
func TestSCIMKeepsTheLastAdmin(t *testing.T) {
	nd := clusterWith(t, 1, withSCIMProvider(nil))[0]
	a := nd.url
	secret := scimToken(t, a)
	id := scimUser(t, a, secret, "root@example.com")
	mustDo(t, 200, "PATCH", a+"/api/v1/users/root@example.com", `{"admin":true}`, admin)

	user := fmt.Sprintf("%s/scim/v2/Users/%d", a, id)
	var e struct{ ScimType, Detail string }
	mustDo(t, 400, "PATCH", user, `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"active","value":false}]}`, scimHdr(secret)).json(t, &e)
	if e.ScimType != "invalidValue" || !strings.Contains(e.Detail, "last enabled admin") {
		t.Errorf("deactivating the last admin: %+v", e)
	}
	mustDo(t, 400, "DELETE", user, "", scimHdr(secret))
	var me struct{ Disabled bool }
	mustDo(t, 200, "GET", a+"/api/v1/users/root@example.com", "", admin).json(t, &me)
	if me.Disabled {
		t.Fatal("the last admin was disabled")
	}
	var audit struct {
		Entries []struct {
			Actor, Target string
			Success       bool
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=scim.user.refused", "", admin).json(t, &audit)
	if len(audit.Entries) != 2 || audit.Entries[0].Actor != "scim:corp" || audit.Entries[0].Target != "root@example.com" ||
		audit.Entries[0].Success {
		t.Errorf("audit = %+v", audit.Entries)
	}

	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"second-admin","password":"a-long-passphrase-1","admin":true}`, admin)
	setActive(t, a, secret, id, "False")
	mustDo(t, 204, "DELETE", user, "", scimHdr(secret))
}

// TestSCIMDeactivationWhileAdminDisabled: SCIM's active=false for a user an admin has disabled waits; the admin's
// enable then applies it instead, and the response says so (warnings); a second enable overrides it. The only
// enabled admin's enable, by the bootstrap token in a recovery, always stands.
func TestSCIMDeactivationWhileAdminDisabled(t *testing.T) {
	nd := clusterWith(t, 1, withSCIMProvider(nil))[0]
	a := nd.url
	secret := scimToken(t, a)
	type result struct {
		Disabled bool
		SCIM     *struct{ DisabledAt, InactiveRequestedAt *time.Time }
		Warnings []string
	}
	bob := scimUser(t, a, secret, "bob@example.com")
	mustDo(t, 200, "PATCH", a+"/api/v1/users/bob@example.com", `{"disabled":true}`, admin)
	setActive(t, a, secret, bob, "False")
	var r result
	if mustDo(t, 200, "GET", a+"/api/v1/users/bob@example.com", "", admin).json(t, &r); r.SCIM == nil ||
		r.SCIM.InactiveRequestedAt == nil || r.SCIM.DisabledAt != nil {
		t.Fatalf("after SCIM's active=false: %+v", r.SCIM)
	}
	r = result{}
	if mustDo(t, 200, "PATCH", a+"/api/v1/users/bob@example.com", `{"disabled":false}`, admin).json(t, &r); !r.Disabled ||
		r.SCIM == nil || r.SCIM.DisabledAt == nil || r.SCIM.InactiveRequestedAt != nil || len(r.Warnings) != 1 ||
		!strings.Contains(r.Warnings[0], "stay disabled") {
		t.Fatalf("enable with SCIM's deactivation pending: %+v %+v", r, r.SCIM)
	}
	r = result{}
	if mustDo(t, 200, "PATCH", a+"/api/v1/users/bob@example.com", `{"disabled":false}`, admin).json(t, &r); r.Disabled ||
		len(r.Warnings) != 0 {
		t.Fatalf("second enable: %+v", r)
	}

	// The only admin, disabled by an admin who has since gone, with SCIM's deactivation pending: the bootstrap
	// token's enable (the recovery) stands.
	root := scimUser(t, a, secret, "root@example.com")
	mustDo(t, 200, "PATCH", a+"/api/v1/users/root@example.com", `{"admin":true}`, admin)
	if _, err := nd.app.Pool.Exec(context.Background(), `UPDATE users SET disabled = true, scim_inactive_requested_at = now()
		WHERE username = 'root@example.com'`); err != nil {
		t.Fatal(err)
	}
	r = result{}
	if mustDo(t, 200, "PATCH", a+"/api/v1/users/root@example.com", `{"disabled":false}`, admin).json(t, &r); r.Disabled ||
		r.SCIM == nil || r.SCIM.InactiveRequestedAt != nil || r.SCIM.DisabledAt != nil || len(r.Warnings) != 1 ||
		!strings.Contains(r.Warnings[0], "only enabled admin") {
		t.Fatalf("the bootstrap token enabling the only admin: %+v %+v", r, r.SCIM)
	}
	mustDo(t, 400, "PATCH", fmt.Sprintf("%s/scim/v2/Users/%d", a, root), `{"schemas":["urn:ietf:params:scim:api:messages:2.0:PatchOp"],
		"Operations":[{"op":"Replace","path":"active","value":false}]}`, scimHdr(secret))
	r = result{}
	if mustDo(t, 200, "GET", a+"/api/v1/users/root@example.com", "", admin).json(t, &r); r.Disabled {
		t.Fatal("the only admin was disabled")
	}
}
