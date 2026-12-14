// SPDX-License-Identifier: Apache-2.0

package scim_test

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/scim"
)

// providers stands in for sso.SSO: entra is an OIDC provider, okta a SAML one.
type providers map[string]string

func (p providers) SCIMSource(name string) (string, bool) {
	s, ok := p[name]
	return s, ok
}

var testProviders = providers{"entra": "oidc:entra", "okta": "saml:okta", "other": "oidc:other"}

// configToken is a SCIM token from the node configuration, bound to entra.
const configToken = "config-token-for-entra-0123456789abcdef"

type env struct {
	t     *testing.T
	store *iam.Store
	url   string
	// tokens are bearer tokens by provider: entra's from the configuration, the others created in the database.
	tokens map[string]string
}

func newEnv(t *testing.T) *env {
	t.Helper()
	store := iam.NewStore(dbtest.New(t), nil)
	mux := http.NewServeMux()
	scim.New(scim.Options{Store: store, Providers: testProviders,
		Tokens: []scim.ConfigToken{{Provider: "entra", Token: configToken}}}).Register(mux)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	e := &env{t: t, store: store, url: srv.URL + "/scim/v2", tokens: map[string]string{"entra": configToken}}
	for _, p := range []string{"okta", "other"} {
		secret, _, err := store.CreateSCIMToken(context.Background(), p, "test", "admin")
		if err != nil {
			t.Fatal(err)
		}
		e.tokens[p] = secret
	}
	return e
}

// do sends a request with the Authorization header auth and returns the status and decoded body.
func (e *env) do(method, path, auth string, body any) (int, map[string]any) {
	e.t.Helper()
	var rd io.Reader
	switch b := body.(type) {
	case nil:
	case string:
		rd = strings.NewReader(b)
	default:
		js, err := json.Marshal(b)
		if err != nil {
			e.t.Fatal(err)
		}
		rd = bytes.NewReader(js)
	}
	req, err := http.NewRequest(method, e.url+path, rd)
	if err != nil {
		e.t.Fatal(err)
	}
	if rd != nil {
		req.Header.Set("Content-Type", "application/scim+json")
	}
	if auth != "" {
		req.Header.Set("Authorization", auth)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		e.t.Fatal(err)
	}
	defer func() { _ = resp.Body.Close() }()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		e.t.Fatal(err)
	}
	var out map[string]any
	if len(bytes.TrimSpace(raw)) > 0 {
		if ct := resp.Header.Get("Content-Type"); ct != "application/scim+json" {
			e.t.Fatalf("%s %s: Content-Type %q", method, path, ct)
		}
		if err := json.Unmarshal(raw, &out); err != nil {
			e.t.Fatalf("%s %s: %v: %s", method, path, err, raw)
		}
	}
	return resp.StatusCode, out
}

func (e *env) as(provider string) string { return "Bearer " + e.tokens[provider] }

// A conversation is a recorded exchange with an identity provider: requests, and what the responses must contain.
type conversation struct {
	Steps []struct {
		Method string          `json:"method"`
		Path   string          `json:"path"`
		Body   json.RawMessage `json:"body"`
		Status int             `json:"status"`
		// Expect is a subset the response must contain: objects match key by key, lists element by element and
		// with the same length.
		Expect json.RawMessage `json:"expect"`
		// Absent lists dotted paths that must not be in the response.
		Absent []string `json:"absent"`
		// Save stores response attributes as variables, which later steps use as ${name}.
		Save map[string]string `json:"save"`
	} `json:"steps"`
}

var varRE = regexp.MustCompile(`\$\{([a-z]+)\}`)

func subst(t *testing.T, s string, vars map[string]string) string {
	t.Helper()
	return varRE.ReplaceAllStringFunc(s, func(m string) string {
		v, ok := vars[m[2:len(m)-1]]
		if !ok {
			t.Fatalf("variable %s is not set", m)
		}
		return v
	})
}

// subset reports where got does not contain want.
func subset(path string, want, got any) error {
	switch w := want.(type) {
	case map[string]any:
		g, ok := got.(map[string]any)
		if !ok {
			return fmt.Errorf("%s: got %v, want an object", path, got)
		}
		for k, v := range w {
			if err := subset(path+"."+k, v, g[k]); err != nil {
				return err
			}
		}
	case []any:
		g, ok := got.([]any)
		if !ok || len(g) != len(w) {
			return fmt.Errorf("%s: got %v, want %d elements", path, got, len(w))
		}
		for i := range w {
			if err := subset(path+"."+strconv.Itoa(i), w[i], g[i]); err != nil {
				return err
			}
		}
	default:
		if fmt.Sprint(want) != fmt.Sprint(got) {
			return fmt.Errorf("%s: got %v, want %v", path, got, want)
		}
	}
	return nil
}

func lookup(v any, path string) (any, bool) {
	for p := range strings.SplitSeq(path, ".") {
		switch t := v.(type) {
		case map[string]any:
			var ok bool
			if v, ok = t[p]; !ok {
				return nil, false
			}
		case []any:
			i, err := strconv.Atoi(p)
			if err != nil || i >= len(t) {
				return nil, false
			}
			v = t[i]
		default:
			return nil, false
		}
	}
	return v, true
}

// TestConversations replays the synthetic Entra ID and Okta conversations in testdata.
func TestConversations(t *testing.T) {
	for _, file := range []string{"entra.json", "okta.json"} {
		provider := strings.TrimSuffix(file, ".json")
		t.Run(provider, func(t *testing.T) {
			raw, err := os.ReadFile(filepath.Join("testdata", file))
			if err != nil {
				t.Fatal(err)
			}
			var conv conversation
			if err := json.Unmarshal(raw, &conv); err != nil {
				t.Fatal(err)
			}
			e := newEnv(t)
			vars := map[string]string{}
			for i, s := range conv.Steps {
				path := subst(t, s.Path, vars)
				var body any
				if len(s.Body) > 0 {
					body = subst(t, string(s.Body), vars)
				}
				status, got := e.do(s.Method, path, e.as(provider), body)
				name := fmt.Sprintf("step %d: %s %s", i+1, s.Method, path)
				if status != s.Status {
					t.Fatalf("%s: status %d, want %d: %v", name, status, s.Status, got)
				}
				if len(s.Expect) > 0 {
					var want any
					if err := json.Unmarshal([]byte(subst(t, string(s.Expect), vars)), &want); err != nil {
						t.Fatalf("%s: %v", name, err)
					}
					if err := subset("", want, got); err != nil {
						t.Fatalf("%s: %v\nresponse: %v", name, err, got)
					}
				}
				for _, p := range s.Absent {
					if _, ok := lookup(got, p); ok {
						t.Fatalf("%s: %s is in the response", name, p)
					}
				}
				for k, p := range s.Save {
					v, ok := lookup(got, p)
					if !ok {
						t.Fatalf("%s: no %s to save", name, p)
					}
					vars[k] = fmt.Sprint(v)
				}
			}
		})
	}
}

func TestAuthentication(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	u, err := e.store.CreateUser(ctx, iam.NewUser{Username: "admin-ish", Admin: true})
	if err != nil {
		t.Fatal(err)
	}
	key, _, err := e.store.CreateToken(ctx, u.ID, iam.NewToken{Name: "k"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := e.store.CreateSession(ctx, u.ID, time.Hour, "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	for _, auth := range []string{
		"",
		"Bearer ",
		"Basic YWRtaW46cGFzc3dvcmQ=",
		"Bearer " + key,
		"Bearer " + session,
		"Bearer " + iam.SCIMTokenPrefix + "not-a-real-token-0000000000",
		"Bearer " + configToken + "x",
		"Token " + configToken,
	} {
		for _, path := range []string{"/Users", "/Groups", "/ServiceProviderConfig", "/Bulk"} {
			status, body := e.do(http.MethodGet, path, auth, nil)
			if status != http.StatusUnauthorized || body["status"] != "401" {
				t.Errorf("GET %s with %.20q: %d %v; want 401", path, auth, status, body)
			}
		}
	}
	for _, auth := range []string{e.as("entra"), "bearer " + configToken, e.as("okta")} {
		if status, body := e.do(http.MethodGet, "/Users", auth, nil); status != http.StatusOK {
			t.Errorf("GET /Users with a SCIM token: %d %v", status, body)
		}
	}

	// A token whose provider is no longer configured is refused.
	secret, _, err := e.store.CreateSCIMToken(ctx, "gone", "old", "admin")
	if err != nil {
		t.Fatal(err)
	}
	if status, _ := e.do(http.MethodGet, "/Users", "Bearer "+secret, nil); status != http.StatusUnauthorized {
		t.Errorf("unconfigured provider: %d", status)
	}
	// Rotation creates a new token and keeps the old one until it is deleted, so the identity provider can be
	// switched over first.
	toks, err := e.store.ListSCIMTokens(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var okta *iam.SCIMToken
	for _, tok := range toks {
		if tok.Provider == "okta" {
			okta = tok
		}
	}
	rotated, _, err := e.store.RotateSCIMToken(ctx, okta.ID, "admin")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{e.tokens["okta"], rotated} {
		if status, _ := e.do(http.MethodGet, "/Users", "Bearer "+s, nil); status != http.StatusOK {
			t.Errorf("token after rotation: %d", status)
		}
	}
	if err := e.store.DeleteSCIMToken(ctx, okta.ID); err != nil {
		t.Fatal(err)
	}
	if status, _ := e.do(http.MethodGet, "/Users", e.as("okta"), nil); status != http.StatusUnauthorized {
		t.Errorf("deleted token: %d", status)
	}
	if status, _ := e.do(http.MethodGet, "/Users", "Bearer "+rotated, nil); status != http.StatusOK {
		t.Errorf("rotated token after the old one was deleted: %d", status)
	}

	// A token that cannot be checked (here: the table is gone, as if the database were unreachable) is a 503 to
	// retry, with a generic detail; not a 401, which identity providers take as a broken connection.
	if _, err := e.store.Pool().Exec(ctx, "ALTER TABLE scim_tokens RENAME TO scim_tokens_away"); err != nil {
		t.Fatal(err)
	}
	req, _ := http.NewRequest(http.MethodGet, e.url+"/Users", nil)
	req.Header.Set("Authorization", "Bearer "+rotated)
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable || res.Header.Get("Retry-After") == "" ||
		strings.Contains(string(body), "scim_tokens") {
		t.Errorf("token check failure: %d, Retry-After %q, %s", res.StatusCode, res.Header.Get("Retry-After"), body)
	}
	if _, err := e.store.Pool().Exec(ctx, "ALTER TABLE scim_tokens_away RENAME TO scim_tokens"); err != nil {
		t.Fatal(err)
	}
	if status, _ := e.do(http.MethodGet, "/Users", "Bearer "+rotated, nil); status != http.StatusOK {
		t.Errorf("once the database is back: %d", status)
	}
}

// TestProviderIsolation checks that a token acts on its own provider's users and groups only.
func TestProviderIsolation(t *testing.T) {
	e := newEnv(t)
	status, ada := e.do(http.MethodPost, "/Users", e.as("entra"), map[string]any{"userName": "ada@example.com"})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, ada)
	}
	id := ada["id"].(string)
	status, grp := e.do(http.MethodPost, "/Groups", e.as("entra"), map[string]any{"displayName": "Eng",
		"members": []any{map[string]any{"value": id}}})
	if status != http.StatusCreated {
		t.Fatalf("create group: %d %v", status, grp)
	}
	gid := grp["id"].(string)

	other := e.as("other")
	for _, r := range []struct{ method, path string }{
		{http.MethodGet, "/Users/" + id}, {http.MethodPut, "/Users/" + id}, {http.MethodPatch, "/Users/" + id},
		{http.MethodDelete, "/Users/" + id}, {http.MethodGet, "/Groups/" + gid}, {http.MethodPut, "/Groups/" + gid},
		{http.MethodPatch, "/Groups/" + gid}, {http.MethodDelete, "/Groups/" + gid},
	} {
		var body any
		switch r.method {
		case http.MethodPut:
			body = map[string]any{"userName": "ada@example.com", "displayName": "Eng"}
		case http.MethodPatch:
			path := "active"
			if strings.HasPrefix(r.path, "/Groups") {
				path = "displayName"
			}
			body = map[string]any{"Operations": []any{map[string]any{"op": "replace", "path": path, "value": "False"}}}
		}
		if status, got := e.do(r.method, r.path, other, body); status != http.StatusNotFound {
			t.Errorf("%s %s by another provider: %d %v", r.method, r.path, status, got)
		}
	}
	if _, list := e.do(http.MethodGet, "/Users", other, nil); list["totalResults"] != float64(0) {
		t.Errorf("another provider lists %v", list)
	}
	if _, list := e.do(http.MethodGet, "/Groups", other, nil); list["totalResults"] != float64(0) {
		t.Errorf("another provider lists groups %v", list)
	}
	// Another provider cannot put entra's user in its group.
	if status, got := e.do(http.MethodPost, "/Groups", other, map[string]any{"displayName": "Other",
		"members": []any{map[string]any{"value": id}}}); status != http.StatusBadRequest && status != http.StatusNotFound {
		t.Errorf("another provider's group with entra's user: %d %v", status, got)
	}
	// The same userName under another provider is a different source: a conflict on the username, not a takeover.
	if status, got := e.do(http.MethodPost, "/Users", other, map[string]any{"userName": "ADA@example.com"}); status != http.StatusConflict {
		t.Errorf("same userName under another provider: %d %v", status, got)
	}
	if _, got := e.do(http.MethodGet, "/Users/"+id, e.as("entra"), nil); got["active"] != true {
		t.Errorf("entra's user changed: %v", got)
	}
}

// TestDeprovisioning checks what active=false and DELETE do to a user's credentials.
func TestDeprovisioning(t *testing.T) {
	e := newEnv(t)
	ctx := context.Background()
	status, ada := e.do(http.MethodPost, "/Users", e.as("okta"), map[string]any{"userName": "ada@example.com", "active": true})
	if status != http.StatusCreated {
		t.Fatalf("create: %d %v", status, ada)
	}
	id := ada["id"].(string)
	uid, _ := strconv.ParseInt(id, 10, 64)
	key, _, err := e.store.CreateToken(ctx, uid, iam.NewToken{Name: "ci"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	works := func() bool {
		_, _, err := e.store.ResolveToken(ctx, key)
		return err == nil
	}
	enabled := func() bool {
		u, err := e.store.GetUserByID(ctx, uid)
		if err != nil {
			t.Fatal(err)
		}
		return !u.Disabled
	}
	patch := func(active any) {
		t.Helper()
		if status, got := e.do(http.MethodPatch, "/Users/"+id, e.as("okta"), map[string]any{
			"schemas":    []string{"urn:ietf:params:scim:api:messages:2.0:PatchOp"},
			"Operations": []any{map[string]any{"op": "replace", "value": map[string]any{"active": active}}},
		}); status != http.StatusOK {
			t.Fatalf("PATCH active=%v: %d %v", active, status, got)
		}
	}
	if !works() || !enabled() {
		t.Fatal("a new user's key does not work")
	}
	patch(false)
	if works() || enabled() {
		t.Fatal("active=false left the user or their key working")
	}
	patch(true)
	if !works() || !enabled() {
		t.Fatal("active=true did not restore the user and their key")
	}
	if status, _ := e.do(http.MethodDelete, "/Users/"+id, e.as("okta"), nil); status != http.StatusNoContent {
		t.Fatalf("DELETE: %d", status)
	}
	if works() {
		t.Fatal("DELETE left the key working")
	}
	if status, _ := e.do(http.MethodGet, "/Users/"+id, e.as("okta"), nil); status != http.StatusNotFound {
		t.Fatalf("GET after DELETE: %d", status)
	}
	// Creating the user again restores the account, without the revoked key.
	status, again := e.do(http.MethodPost, "/Users", e.as("okta"), map[string]any{"userName": "Ada@Example.com"})
	if status != http.StatusCreated || again["id"] != id || again["active"] != true {
		t.Fatalf("POST after DELETE: %d %v", status, again)
	}
	if works() {
		t.Fatal("the restored user's revoked key works again")
	}
}

func TestDiscovery(t *testing.T) {
	e := newEnv(t)
	for _, path := range []string{"/ServiceProviderConfig", "/ResourceTypes", "/ResourceTypes/User", "/Schemas",
		"/Schemas/urn:ietf:params:scim:schemas:core:2.0:User"} {
		if status, got := e.do(http.MethodGet, path, e.as("entra"), nil); status != http.StatusOK {
			t.Errorf("GET %s: %d %v", path, status, got)
		}
	}
	for _, path := range []string{"/ResourceTypes/Nope", "/Schemas/urn:x", "/Bulk", "/Me"} {
		if status, got := e.do(http.MethodGet, path, e.as("entra"), nil); status != http.StatusNotFound || got["status"] != "404" {
			t.Errorf("GET %s: %d %v", path, status, got)
		}
	}
	if status, got := e.do(http.MethodPost, "/Users", e.as("entra"), "not json"); status != http.StatusBadRequest ||
		got["scimType"] != "invalidSyntax" {
		t.Errorf("bad body: %d %v", status, got)
	}
}
