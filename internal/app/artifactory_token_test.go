// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"encoding/json"
	"net/http"
	"net/url"
	"strings"
	"testing"
	"time"
)

// TestArtifactoryToken covers POST api/security/token as jf c add with a password uses it: a short-lived Stashyard
// key of the caller, never wider or longer-lived than the credentials used, created and audited through the native
// API; and api/security/encryptedPassword, which answers 409.
func TestArtifactoryToken(t *testing.T) {
	w := newFilesWorld(t)
	form := func(hdr map[string]string, v url.Values) resp {
		t.Helper()
		return do(t, "POST", w.url+"/artifactory/api/security/token", strings.NewReader(v.Encode()),
			withHdr(hdr, "Content-Type", "application/x-www-form-urlencoded"))
	}
	type token struct {
		AccessToken  string `json:"access_token"`
		ExpiresIn    int64  `json:"expires_in"`
		Scope        string `json:"scope"`
		TokenType    string `json:"token_type"`
		RefreshToken string `json:"refresh_token"`
	}
	mint := func(hdr map[string]string, v url.Values) token {
		t.Helper()
		r := form(hdr, v)
		var tk token
		if r.code != http.StatusOK || json.Unmarshal(r.body, &tk) != nil || r.hdr.Get("Cache-Control") != "no-store" {
			t.Fatalf("token = %d %s %v", r.code, r.body, r.hdr)
		}
		return tk
	}
	dana := map[string]string{"Authorization": "Basic " + basic("dana", userPW)}
	// What the JFrog CLI sends on its first run after jf c add --user --password.
	cli := url.Values{"username": {"dana"}, "scope": {"member-of-groups:*"}, "expires_in": {"3600"}, "refreshable": {"true"}}

	if r := form(nil, cli); r.code != 401 || r.hdr.Get("WWW-Authenticate") == "" || jfrogError(t, r) == "" {
		t.Errorf("anonymous = %d %s", r.code, r.body)
	}
	tk := mint(dana, cli)
	if !strings.HasPrefix(tk.AccessToken, "sy_") || tk.TokenType != "Bearer" || tk.Scope != "member-of-groups:*" ||
		tk.ExpiresIn < 3590 || tk.ExpiresIn > 3600 || tk.RefreshToken != "" {
		t.Errorf("token = %+v", tk)
	}
	// It is dana's key, with dana's permissions, listed as hers.
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/t/a.txt", "a", bearerOf(tk.AccessToken))
	if r := do(t, "GET", w.url+"/artifactory/api/storage/secret", nil, bearerOf(tk.AccessToken)); r.code != 404 {
		t.Errorf("a repository dana may not read = %d", r.code)
	}
	var keys struct {
		Tokens []struct {
			Name, Origin string
			ReadOnly     bool
			ExpiresAt    time.Time
		}
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/tokens", "", bearerOf(tk.AccessToken)).json(t, &keys)
	found := false
	for _, k := range keys.Tokens {
		if k.Name == "artifactory api/security/token" {
			found = true
			if until := time.Until(k.ExpiresAt); until > time.Hour || until < 59*time.Minute || k.Origin != "api" {
				t.Errorf("key = %+v", k)
			}
		}
	}
	if !found {
		t.Errorf("keys = %+v", keys.Tokens)
	}
	// The defaults: an hour, the caller's own permissions.
	if tk := mint(dana, url.Values{}); tk.ExpiresIn < 3590 || tk.Scope != "member-of-groups:*" {
		t.Errorf("defaults = %+v", tk)
	}
	// A key created with a read-only key is read-only; one created with a key expiring sooner expires with it.
	if r := do(t, "PUT", w.url+"/artifactory/files/t/b.txt", strings.NewReader("b"), bearerOf(mint(w.danaRO, cli).AccessToken)); r.code != 403 {
		t.Errorf("deploy with a key from a read-only key = %d %s", r.code, r.body)
	}
	var short struct{ Secret string }
	mustDo(t, 201, "POST", w.url+"/api/v1/tokens", `{"name":"short","expiresIn":"10m"}`, dana).json(t, &short)
	if tk := mint(bearerOf(short.Secret), cli); tk.ExpiresIn > 600 || tk.ExpiresIn < 590 {
		t.Errorf("from a key expiring in 10 minutes = %+v", tk)
	}
	// The same through X-JFrog-Art-Api, as an Artifactory API key would be sent.
	mint(map[string]string{"X-JFrog-Art-Api": short.Secret}, cli)
	// One created with a key limited to some repositories is limited to them too: files-q, where dana may deploy,
	// does not exist for it.
	var limited struct{ Secret string }
	mustDo(t, 201, "POST", w.url+"/api/v1/tokens", `{"name":"limited","repositories":["files"]}`, dana).json(t, &limited)
	child := bearerOf(mint(bearerOf(limited.Secret), cli).AccessToken)
	mustDo(t, 201, "PUT", w.url+"/artifactory/files/t/limited.txt", "l", child)
	if r := do(t, "PUT", w.url+"/artifactory/files-q/limited.txt", strings.NewReader("l"), child); r.code != 404 {
		t.Errorf("deploy outside the parent key's repositories = %d %s", r.code, r.body)
	}
	// The answer's scope is the key's, whichever accepted scope was asked for.
	if tk := mint(dana, url.Values{"scope": {"api:*"}}); tk.Scope != "member-of-groups:*" {
		t.Errorf("scope = %q", tk.Scope)
	}

	// Refused: someone else's key (an admin's request too), what keys cannot be, and what is not a form.
	if r := form(dana, url.Values{"username": {"admin"}}); r.code != 403 || jfrogError(t, r) == "" {
		t.Errorf("for another user = %d %s", r.code, r.body)
	}
	if r := form(admin, url.Values{"username": {"dana"}}); r.code != 403 || jfrogError(t, r) == "" {
		t.Errorf("an admin, for dana = %d %s", r.code, r.body)
	}
	// The bootstrap token has no keys of its own; a key from a CI exchange creates none.
	if r := form(admin, url.Values{}); r.code != 400 || !strings.Contains(jfrogError(t, r), "bootstrap") {
		t.Errorf("the bootstrap token = %d %s", r.code, r.body)
	}
	owner, err := w.n.app.IAM.GetUser(context.Background(), "dana")
	if err != nil {
		t.Fatal(err)
	}
	ciKey, _, err := w.n.app.IAM.CreateCIToken(context.Background(), owner.ID, "ci:test", nil, false, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if r := form(bearerOf(ciKey), cli); r.code != 403 || !strings.Contains(jfrogError(t, r), "CI exchange") {
		t.Errorf("a CI key = %d %s", r.code, r.body)
	}
	for _, c := range []struct {
		v    url.Values
		want string
	}{
		{url.Values{"expires_in": {"0"}}, "never expire"},
		{url.Values{"expires_in": {"-5"}}, "seconds"},
		{url.Values{"expires_in": {"3153600000"}}, "maximum key lifetime"},
		{url.Values{"grant_type": {"refresh_token"}, "refresh_token": {"x"}}, "refresh"},
		{url.Values{"grant_type": {"refresh_token"}}, "cannot be refreshed"},
		{url.Values{"scope": {"member-of-groups:readers"}}, "not supported"},
		{url.Values{"audience": {"jfrt@*"}}, "audience"},
		{url.Values{"refreshable": {"perhaps"}}, "refreshable"},
		{url.Values{"description": {"x"}}, "not supported"},
		{url.Values{"scope": {"api:*", "member-of-groups:*"}}, "more than once"},
	} {
		if r := form(dana, c.v); r.code != 400 || !strings.Contains(jfrogError(t, r), c.want) {
			t.Errorf("%v = %d %s", c.v, r.code, r.body)
		}
	}
	if r := do(t, "POST", w.url+"/artifactory/api/security/token", strings.NewReader(`{"username":"dana"}`),
		withHdr(dana, "Content-Type", "application/json")); r.code != 400 || jfrogError(t, r) == "" {
		t.Errorf("JSON = %d %s", r.code, r.body)
	}
	if r := do(t, "GET", w.url+"/artifactory/api/security/token", nil, dana); r.code != 405 {
		t.Errorf("GET = %d %s", r.code, r.body)
	}

	// Every key created is audited as natively, marked as made through this API.
	var audit struct {
		Entries []struct {
			Actor, Target string
			Details       map[string]any
		}
	}
	mustDo(t, 200, "GET", w.url+"/api/v1/audit?action=token.create", "", admin).json(t, &audit)
	marked := 0
	for _, e := range audit.Entries {
		if e.Details["api"] == "artifactory" {
			marked++
			if e.Target != "dana" || e.Details["name"] != "artifactory api/security/token" {
				t.Errorf("audit entry = %+v", e)
			}
		}
	}
	if marked != 7 {
		t.Errorf("%d audited keys marked, want 7: %+v", marked, audit.Entries)
	}

	// The CLI asks for an encrypted password unless --enc-password=false: 409, which it reads as "not supported".
	if r := do(t, "GET", w.url+"/artifactory/api/security/encryptedPassword", nil, dana); r.code != 409 ||
		!strings.Contains(jfrogError(t, r), "--enc-password=false") {
		t.Errorf("encryptedPassword = %d %s", r.code, r.body)
	}
}
