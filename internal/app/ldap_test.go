// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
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
