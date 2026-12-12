// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/ldapauth/ldaptest"
)

// TestLDAPSignIn signs directory users in to the portal and to package clients (basic auth) against OpenLDAP,
// maps their directory groups to Stashyard groups on every node, keeps local accounts local, and stops a disabled
// directory user at once even while their sign-in is cached.
func TestLDAPSignIn(t *testing.T) {
	f := ldaptest.New(t)
	nodes := clusterWith(t, 2, func(c *config.Config) { c.Auth.LDAP = f.Config })
	a, b := nodes[0].url, nodes[1].url

	var prov struct{ LDAP bool }
	mustDo(t, 200, "GET", a+"/api/v1/auth/providers", "", nil).json(t, &prov)
	if !prov.LDAP {
		t.Error("providers do not announce LDAP sign-in")
	}

	// The directory group "developers" maps to the Stashyard group "devs", which may deploy to "team".
	mustDo(t, 201, "POST", a+"/api/v1/groups", `{"name":"devs","externalNames":["developers"]}`, admin)
	createRepo(t, a, `{"name":"team","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", a+"/api/v1/permissions", `{"name":"team","repositories":["team"],
		"grants":[{"group":"devs","actions":["read","deploy"]}]}`, admin)

	// Portal sign-in on one node; the session and the group mapping hold on the other.
	cookie := login(t, a, "alice", ldaptest.Password)
	var me struct {
		Username, Email, Source, Method string
		Groups                          []string
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", cookieHdr(cookie, false)).json(t, &me)
	if me.Username != "alice" || me.Email != "alice@example.org" || me.Source != "ldap" || !slices.Contains(me.Groups, "devs") {
		t.Errorf("me = %+v", me)
	}
	mustDo(t, 401, "POST", a+"/api/v1/auth/login", `{"username":"alice","password":"wrong-password"}`, jsonCT)

	// Package clients send the directory password with basic auth.
	alice := map[string]string{"Authorization": "Basic " + basic("alice", ldaptest.Password)}
	mustDo(t, 201, "PUT", b+"/generic/team/tool.bin", "x", alice)
	mustDo(t, 200, "GET", a+"/generic/team/tool.bin", "", alice)
	mustDo(t, 401, "GET", a+"/generic/team/tool.bin", "", map[string]string{"Authorization": "Basic " + basic("alice", "wrong-password")})
	// A local account named like a directory user keeps its local password; the directory's does not work.
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"bob","password":"`+userPW+`"}`, admin)
	login(t, a, "bob", userPW)
	mustDo(t, 401, "POST", a+"/api/v1/auth/login", `{"username":"bob","password":"`+ldaptest.Password+`"}`, jsonCT)
	mustDo(t, 401, "GET", a+"/generic/team/tool.bin", "", map[string]string{"Authorization": "Basic " + basic("bob", ldaptest.Password)})

	// Disabling a directory user stops them at once on every node, although the sign-in is cached.
	mustDo(t, 200, "PATCH", a+"/api/v1/users/alice", `{"disabled":true}`, admin)
	mustDo(t, 401, "GET", a+"/generic/team/tool.bin", "", alice)
	mustDo(t, 401, "GET", b+"/generic/team/tool.bin", "", alice)
	mustDo(t, 401, "POST", b+"/api/v1/auth/login", `{"username":"alice","password":"`+ldaptest.Password+`"}`, jsonCT)
}

// TestLDAPSync removes a user from the directory and checks that the scheduled sync disables them, so that their
// API key stops working, while a user still in the directory keeps theirs.
func TestLDAPSync(t *testing.T) {
	f := ldaptest.New(t)
	nodes := clusterWith(t, 2, func(c *config.Config) { c.Auth.LDAP = f.Config })
	a, b := nodes[0].url, nodes[1].url

	keyOf := func(user string) map[string]string {
		t.Helper()
		var key struct{ Secret string }
		mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"ci","expiresIn":"30d"}`,
			cookieHdr(login(t, a, user, ldaptest.Password), true)).json(t, &key)
		return bearerOf(key.Secret)
	}
	alice, carol := keyOf("alice"), keyOf("carol")
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", carol)

	sync := func() {
		t.Helper()
		if _, _, err := jobs.Enqueue(context.Background(), nodes[1].app.Pool, "ldap.sync", struct{}{}, jobs.EnqueueOptions{}); err != nil {
			t.Fatal(err)
		}
		nodes[1].app.Queue.Kick()
	}
	// While carol is in the directory the sync leaves her alone.
	sync()
	time.Sleep(time.Second)
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", carol)

	f.Delete(t, "carol")
	mustDo(t, 200, "GET", a+"/api/v1/auth/me", "", carol) // the key does not go through the directory
	sync()
	code := 0
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if code = do(t, "GET", a+"/api/v1/auth/me", nil, carol).code; code == 401 {
			break
		}
	}
	if code != 401 {
		t.Fatalf("carol's key after the sync = %d, want 401", code)
	}
	mustDo(t, 401, "GET", b+"/api/v1/auth/me", "", carol)
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", alice)

	var u struct{ Disabled bool }
	mustDo(t, 200, "GET", a+"/api/v1/users/carol", "", admin).json(t, &u)
	if !u.Disabled {
		t.Error("carol is not disabled")
	}
	var log struct {
		Entries []struct{ Actor, Target string }
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=user.disable", "", admin).json(t, &log)
	if len(log.Entries) != 1 || log.Entries[0].Actor != "system" || log.Entries[0].Target != "carol" {
		t.Errorf("audit = %+v", log.Entries)
	}
}
