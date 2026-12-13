// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// fakeGitHub is a GitHub OAuth app endpoint and the REST API calls a sign-in makes, as GitHub Enterprise Server
// lays them out (<url>/login/oauth/..., <url>/api/v3/...). Its authorize endpoint approves at once.
type fakeGitHub struct {
	*httptest.Server
	t *testing.T

	mu        sync.Mutex
	codes     map[string]url.Values // code -> authorize parameters
	authorize url.Values            // the last authorize request

	user   map[string]any
	emails []map[string]any
	orgs   []string
	teams  [][2]string // org, slug
	// nextHost, if set, is the host the next-page links point at.
	nextHost string
	revoked  int
	// accounts maps a login to the account id GET /users/{login} returns now.
	accounts map[string]int64
	lookups  int
	// dead makes the API refuse the access token (revoked by the user); down makes it fail with 503.
	dead, down bool
}

const githubToken = "gho_fake_access_token"

func newFakeGitHub(t *testing.T) *fakeGitHub {
	t.Helper()
	f := &fakeGitHub{t: t, codes: map[string]url.Values{}}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	mux.HandleFunc("GET /login/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randomString()
		f.mu.Lock()
		f.codes[code], f.authorize = q, q
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("POST /login/oauth/access_token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		f.mu.Lock()
		req, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || req.Get("code_challenge_method") != "S256" ||
			base64.RawURLEncoding.EncodeToString(sum[:]) != req.Get("code_challenge") ||
			r.PostForm.Get("client_id") != "stashyard-app" || r.PostForm.Get("client_secret") != "app-secret" ||
			r.PostForm.Get("redirect_uri") != req.Get("redirect_uri") {
			// GitHub answers a bad exchange with 200 and an error in the body.
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
			_, _ = io.WriteString(w, "error=bad_verification_code&error_description=The+code+passed+is+incorrect")
			return
		}
		w.Header().Set("Content-Type", "application/x-www-form-urlencoded; charset=utf-8")
		_, _ = io.WriteString(w, "access_token="+githubToken+"&scope=read%3Aorg%2Cread%3Auser%2Cuser%3Aemail&token_type=bearer")
	})
	api := func(path string, h func(w http.ResponseWriter, r *http.Request) any) {
		mux.HandleFunc("GET /api/v3"+path, func(w http.ResponseWriter, r *http.Request) {
			f.mu.Lock()
			dead, down := f.dead, f.down
			f.mu.Unlock()
			if down {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if r.Header.Get("Authorization") != "Bearer "+githubToken || dead {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(h(w, r))
		})
	}
	api("/user", func(http.ResponseWriter, *http.Request) any { return f.user })
	// Lists come one entry a page, with RFC 8288 next links, to exercise paging.
	paged := func(path string, items func() []any) {
		api(path, func(w http.ResponseWriter, r *http.Request) any {
			all := items()
			page, _ := strconv.Atoi(r.URL.Query().Get("page"))
			page = max(page, 1)
			out := []any{}
			if page <= len(all) {
				out = append(out, all[page-1])
			}
			if page < len(all) {
				host := r.Host
				if f.nextHost != "" {
					host = f.nextHost
				}
				next := fmt.Sprintf("https://%s/api/v3%s?per_page=100&page=%d", host, path, page+1)
				w.Header().Set("Link", `<`+next+`>; rel="next"`)
			}
			return out
		})
	}
	paged("/user/emails", func() []any {
		out := []any{}
		for _, e := range f.emails {
			out = append(out, e)
		}
		return out
	})
	paged("/user/orgs", func() []any {
		out := []any{}
		for _, o := range f.orgs {
			out = append(out, map[string]any{"login": o})
		}
		return out
	})
	paged("/user/teams", func() []any {
		out := []any{}
		for _, t := range f.teams {
			out = append(out, map[string]any{"slug": t[1], "organization": map[string]any{"login": t[0]}})
		}
		return out
	})
	// Public profiles need no token (Stashyard resolves allowedUsers logins without one).
	mux.HandleFunc("GET /api/v3/users/{login}", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		defer f.mu.Unlock()
		f.lookups++
		id, ok := f.accounts[strings.ToLower(r.PathValue("login"))]
		if !ok || r.Header.Get("Authorization") != "" {
			w.WriteHeader(http.StatusNotFound)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"id": id, "login": r.PathValue("login"), "type": "User"})
	})
	mux.HandleFunc("DELETE /api/v3/applications/stashyard-app/token", func(w http.ResponseWriter, r *http.Request) {
		user, pw, _ := r.BasicAuth()
		var body struct {
			AccessToken string `json:"access_token"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if user == "stashyard-app" && pw == "app-secret" && body.AccessToken == githubToken {
			f.mu.Lock()
			f.revoked++
			f.mu.Unlock()
		}
		w.WriteHeader(http.StatusNoContent)
	})
	return f
}

func (f *fakeGitHub) login(t *testing.T, h *harness) (int, string) {
	t.Helper()
	res, err := h.client.Get(h.srv.URL + "/api/v1/auth/github/gh/login?returnTo=/ui/repos")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	return res.StatusCode, string(body)
}

func TestGitHubLogin(t *testing.T) {
	gh := newFakeGitHub(t)
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedOrganizations: []string{"Example-Org"}, AllowedTeams: []string{"example-org/platform"}}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	ctx := context.Background()
	for name, ext := range map[string]string{"everyone": "github:gh:example-org", "platform": "github:gh:example-org/platform",
		// A group mapped from another provider, and a GitHub org nobody allowed: an org of the same name must not
		// join either.
		"admins": "admins", "gh-admins": "github:gh:admins"} {
		if _, err := h.store.CreateGroup(ctx, &iam.Group{Name: name, ExternalNames: []string{ext}}); err != nil {
			t.Fatal(err)
		}
	}
	gh.user = map[string]any{"id": 4242, "login": "Octo-Cat", "name": "Octo Cat", "email": "public@example.org"}
	gh.emails = []map[string]any{
		{"email": "public@example.org", "primary": false, "verified": true},
		{"email": "owner@example.com", "primary": true, "verified": true},
	}
	gh.orgs = []string{"admins", "other-org", "Example-Org"} // the allowed one is on the third page
	gh.teams = [][2]string{{"admins", "admins"}, {"other-org", "ops"}, {"Example-Org", "platform"}}

	if code, body := gh.login(t, h); code != http.StatusOK || body != "portal /ui/repos" {
		t.Fatalf("login ended with %d %q", code, body)
	}
	if q := gh.authorize; q.Get("client_id") != "stashyard-app" || q.Get("code_challenge_method") != "S256" ||
		q.Get("state") == "" || q.Get("scope") != "read:user user:email read:org" ||
		q.Get("redirect_uri") != h.srv.URL+"/api/v1/auth/github/gh/callback" {
		t.Errorf("authorize request: %v", q)
	}
	if !slices.Equal(h.sessions, []string{"octo-cat/github:gh"}) {
		t.Errorf("sessions = %v", h.sessions)
	}
	u, err := h.store.GetUser(ctx, "octo-cat")
	if err != nil || u.Source != "github:gh" || u.ExternalID() != "4242" || u.Email != "owner@example.com" ||
		u.DisplayName != "Octo Cat" || !slices.Equal(u.Groups, []string{"everyone", "platform"}) {
		t.Errorf("user %+v %v", u, err)
	}
	if p := h.sso.Providers(); len(p) != 1 || p[0].Type != "github" || p[0].LoginURL != "/api/v1/auth/github/gh/login" ||
		p[0].DisplayName != "GitHub" {
		t.Errorf("providers = %+v", p)
	}

	// A renamed GitHub account is the same user: the numeric id identifies it, not the login.
	gh.user["login"] = "octo-renamed"
	if code, _ := gh.login(t, h); code != http.StatusOK || h.sessions[len(h.sessions)-1] != "octo-cat/github:gh" {
		t.Errorf("renamed login: %d %v", code, h.sessions)
	}
	gh.user["login"] = "Octo-Cat"

	refused := func(why string) {
		t.Helper()
		n := len(h.sessions)
		if code, body := gh.login(t, h); code != http.StatusUnauthorized || len(h.sessions) != n {
			t.Errorf("%s: %d %s", why, code, body)
		}
	}
	// Only the verified primary address counts.
	gh.emails = []map[string]any{
		{"email": "public@example.org", "primary": false, "verified": true},
		{"email": "owner@example.com", "primary": true, "verified": false},
	}
	refused("unverified primary email")
	gh.emails[1]["verified"] = true

	// Organization and team restrictions.
	gh.orgs = []string{"other-org"}
	gh.teams = [][2]string{{"other-org", "ops"}}
	refused("not in an allowed organization")
	gh.orgs = []string{"other-org", "example-org"}
	gh.teams = [][2]string{{"example-org", "web"}}
	refused("in the organization but not an allowed team")
	gh.teams = [][2]string{{"example-org", "platform"}}

	// A next-page link off the API host is not followed.
	gh.nextHost = "registry.example.org"
	refused("next link to another host")
	gh.nextHost = ""

	// A callback without the browser's state cookie, or with another state, is refused.
	bare := &http.Client{Transport: gh.Client().Transport}
	res, err := bare.Get(h.srv.URL + "/api/v1/auth/github/gh/callback?code=x&state=y")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("callback without state = %d", res.StatusCode)
	}
	noRedirect := &http.Client{Transport: gh.Client().Transport, Jar: h.client.Jar,
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, err = noRedirect.Get(h.srv.URL + "/api/v1/auth/github/gh/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	res, err = noRedirect.Get(h.srv.URL + "/api/v1/auth/github/gh/callback?code=x&state=forged")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "state mismatch") {
		t.Errorf("forged state = %d %s", res.StatusCode, body)
	}

	// The user denies consent: refused, and GitHub's (attacker-controllable) description is not echoed.
	res, err = noRedirect.Get(h.srv.URL + "/api/v1/auth/github/gh/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	authorize, _ := url.Parse(res.Header.Get("Location"))
	res, err = noRedirect.Get(h.srv.URL + "/api/v1/auth/github/gh/callback?" + url.Values{"error": {"access_denied"},
		"error_description": {"<script>alert(1)</script>"}, "state": {authorize.Query().Get("state")}}.Encode())
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || !strings.Contains(string(body), "not granted") ||
		strings.Contains(string(body), "script") {
		t.Errorf("denied consent = %d %s", res.StatusCode, body)
	}

	// A used state cookie replayed with its callback URL is refused.
	res, err = noRedirect.Get(h.srv.URL + "/api/v1/auth/github/gh/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	var state *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == stateCookie {
			state = c
		}
	}
	res, err = noRedirect.Get(res.Header.Get("Location")) // GitHub approves and redirects back
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	callback := res.Header.Get("Location")
	res, err = noRedirect.Get(callback)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusFound || state == nil {
		t.Fatalf("stepwise login = %d", res.StatusCode)
	}
	n := len(h.sessions)
	replay, _ := http.NewRequestWithContext(ctx, http.MethodGet, callback, nil)
	replay.AddCookie(state)
	res, err = bare.Do(replay)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || len(h.sessions) != n {
		t.Errorf("replayed callback = %d, sessions %d -> %d", res.StatusCode, n, len(h.sessions))
	}

	// The last good login still works, and every token used was revoked.
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Errorf("final login: %d %s", code, body)
	}
	gh.mu.Lock()
	revoked := gh.revoked
	gh.mu.Unlock()
	if revoked < len(h.sessions) {
		t.Errorf("revoked %d tokens for %d sign-ins", revoked, len(h.sessions))
	}
}

func TestGitHubConfig(t *testing.T) {
	opts := Options{Key: []byte(strings.Repeat("k", 32)), PublicURL: "https://registry.example.org"}
	s, err := New(opts, nil, nil, []GitHubConfig{{ClientID: "c", ClientSecret: "s", AllowAnyAccount: true}})
	if err != nil {
		t.Fatal(err)
	}
	p := s.github["github"]
	if p == nil || p.cfg.URL != "https://github.com" || p.cfg.APIURL != "https://api.github.com" {
		t.Errorf("defaults: %+v", p)
	}
	s, err = New(opts, nil, nil, []GitHubConfig{{Name: "ghes", ClientID: "c", ClientSecret: "s", URL: "https://git.example.org/"}})
	if err != nil || s.github["ghes"].cfg.APIURL != "https://git.example.org/api/v3" {
		t.Errorf("enterprise server: %v", err)
	}
	for name, c := range map[string]GitHubConfig{
		"no secret":    {ClientID: "c"},
		"bad team":     {ClientID: "c", ClientSecret: "s", AllowedTeams: []string{"example-org"}},
		"bad org":      {ClientID: "c", ClientSecret: "s", AllowedOrganizations: []string{"a/b"}},
		"bad url":      {ClientID: "c", ClientSecret: "s", URL: "ftp://git.example.org"},
		"bad name":     {Name: "Bad Name", ClientID: "c", ClientSecret: "s"},
		"bad user":     {ClientID: "c", ClientSecret: "s", AllowedUsers: []string{"a/b:1"}},
		"bad user id":  {ClientID: "c", ClientSecret: "s", AllowedUsers: []string{"example-user:x"}},
		"zero user id": {ClientID: "c", ClientSecret: "s", AllowedUsers: []string{"example-user:0"}},
		"no key or ok": {},
		// On github.com, anyone can make an account: a list or an explicit allowAnyAccount is required.
		"anyone on github.com": {ClientID: "c", ClientSecret: "s"},
	} {
		if _, err := New(opts, nil, nil, []GitHubConfig{c}); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A personal server: only one pinned account, no organizations.
	if _, err := New(opts, nil, nil, []GitHubConfig{{ClientID: "c", ClientSecret: "s",
		AllowedUsers: []string{"example-user:4242"}}}); err != nil {
		t.Errorf("allowedUsers alone: %v", err)
	}
	if _, err := New(opts, []OIDCConfig{{Name: "github", Issuer: "https://idp.example.org", ClientID: "c"}}, nil,
		[]GitHubConfig{{ClientID: "c", ClientSecret: "s", AllowAnyAccount: true}}); err == nil {
		t.Error("a name used twice was accepted")
	}
	if got := nextLink(`<https://api.github.com/user/orgs?page=2>; rel="next", <https://api.github.com/user/orgs?page=5>; rel="last"`); got != "https://api.github.com/user/orgs?page=2" {
		t.Errorf("nextLink = %q", got)
	}
	if got := nextLink(`<https://api.github.com/user/orgs?page=1>; rel="prev"`); got != "" {
		t.Errorf("nextLink without next = %q", got)
	}
}

// TestGitHubAllowedUsers: allowedUsers admits accounts by numeric id, so a renamed account still signs in and a new
// account that takes a listed login does not; a refused account is never created.
func TestGitHubAllowedUsers(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.accounts = map[string]int64{"example-user": 4242}
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		// One login pinned to its id, one resolved at start-up.
		AllowedUsers: []string{"old-name:7", "Example-User"}}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	ctx := context.Background()
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.orgs = []string{"example-org"}
	if got := h.sso.github["gh"].users; len(got) != 2 || got[0].id != 7 || got[1].id != 4242 {
		t.Fatalf("allowed users = %+v", got)
	}

	// The resolved login's account signs in; organizations do not matter.
	gh.user = map[string]any{"id": 4242, "login": "example-user", "name": "Example User"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Fatalf("allowed id: %d %s", code, body)
	}
	// The pinned account, since renamed: its id still matches.
	gh.user = map[string]any{"id": 7, "login": "new-name"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Fatalf("renamed account: %d %s", code, body)
	}
	// A new account that took a listed login has another id: refused, and never created.
	for _, login := range []string{"old-name", "example-user"} {
		gh.user = map[string]any{"id": 9999, "login": login}
		if code, _ := gh.login(t, h); code != http.StatusUnauthorized {
			t.Errorf("%s with another id: %d, want 401", login, code)
		}
	}
	if !slices.Equal(h.sessions, []string{"example-user/github:gh", "new-name/github:gh"}) {
		t.Errorf("sessions = %v", h.sessions)
	}
	if _, err := h.store.GetUser(ctx, "old-name"); err == nil {
		t.Error("the refused account old-name was created")
	}
	if u, err := h.store.GetUser(ctx, "example-user"); err != nil || u.ExternalID() != "4242" {
		t.Errorf("example-user = %+v, %v", u, err)
	}
	gh.mu.Lock()
	lookups := gh.lookups
	gh.mu.Unlock()
	if lookups != 1 {
		t.Errorf("looked up logins %d times, want once at start-up", lookups)
	}
}

// TestGitHubAllowedUsersWithOrganizations: with both lists, an account passes either.
func TestGitHubAllowedUsersWithOrganizations(t *testing.T) {
	gh := newFakeGitHub(t)
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedUsers: []string{"example-user:4242"}, AllowedOrganizations: []string{"example-org"}}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.user = map[string]any{"id": 4242, "login": "example-user"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Errorf("listed user outside the organization: %d %s", code, body)
	}
	gh.user, gh.orgs = map[string]any{"id": 5, "login": "member"}, []string{"example-org"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Errorf("organization member: %d %s", code, body)
	}
	gh.user, gh.orgs = map[string]any{"id": 6, "login": "stranger"}, []string{"other-org"}
	if code, _ := gh.login(t, h); code != http.StatusUnauthorized {
		t.Errorf("stranger: %d, want 401", code)
	}
}

// TestGitHubAllowedUsersUnresolved: a login that cannot be resolved admits nobody, and is retried later.
func TestGitHubAllowedUsersUnresolved(t *testing.T) {
	gh := newFakeGitHub(t)
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedUsers: []string{"example-user"}}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.user = map[string]any{"id": 4242, "login": "example-user"}
	if code, _ := gh.login(t, h); code != http.StatusUnauthorized || len(h.sessions) != 0 {
		t.Fatalf("unresolved login: %d, sessions %v", code, h.sessions)
	}
	// Once GitHub answers and the retry interval has passed, the login resolves.
	gh.mu.Lock()
	gh.accounts = map[string]int64{"example-user": 4242}
	gh.mu.Unlock()
	p := h.sso.github["gh"]
	p.mu.Lock()
	p.resolved = time.Now().Add(-githubResolveEvery)
	p.mu.Unlock()
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Errorf("after resolving: %d %s", code, body)
	}
}

// TestGitHubMembershipCheck (issue #51): with membershipCheck, a sign-in keeps the OAuth token, sealed, instead of
// revoking it; the hourly check confirms users who still pass the allowed lists, and rejects (and revokes the token
// of) users who left the allowed organization or revoked the token. GitHub being down changes nothing, so the
// inactivity limit applies. Signing in again clears the rejection.
func TestGitHubMembershipCheck(t *testing.T) {
	gh := newFakeGitHub(t)
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedOrganizations: []string{"example-org"}, MembershipCheck: true}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	ctx := context.Background()
	gh.user = map[string]any{"id": 4242, "login": "octo-cat", "name": "Octo Cat"}
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.orgs = []string{"example-org"}
	revoked := func() int {
		gh.mu.Lock()
		defer gh.mu.Unlock()
		return gh.revoked
	}
	user := func() *iam.User {
		t.Helper()
		u, err := h.store.GetUser(ctx, "octo-cat")
		if err != nil {
			t.Fatal(err)
		}
		return u
	}
	stored := func() *iam.RefreshToken {
		t.Helper()
		tok, err := h.store.GetRefreshToken(ctx, user().ID)
		if errors.Is(err, iam.ErrNotFound) {
			return nil
		}
		if err != nil {
			t.Fatal(err)
		}
		return tok
	}
	check := func() []Rejection {
		t.Helper()
		r, err := h.sso.CheckRefreshTokens(ctx)
		if err != nil {
			t.Fatal(err)
		}
		return r
	}
	signIn := func() {
		t.Helper()
		if code, body := gh.login(t, h); code != http.StatusOK {
			t.Fatalf("login: %d %s", code, body)
		}
	}

	signIn()
	if !h.sso.RefreshCheckEnabled() {
		t.Error("check not enabled")
	}
	tok := stored()
	if tok == nil || tok.Provider != "github:gh" || strings.Contains(tok.Sealed, githubToken) || tok.ExternalID != "4242" {
		t.Fatalf("stored token = %+v", tok)
	}
	if revoked() != 0 {
		t.Error("the kept token was revoked")
	}

	// Still a member: confirmed.
	if _, err := h.store.Pool().Exec(ctx, `UPDATE users SET idp_confirmed_at = now() - interval '10 days',
		last_login_at = now() - interval '10 days', created_at = now() - interval '10 days'`); err != nil {
		t.Fatal(err)
	}
	if r := check(); len(r) != 0 {
		t.Errorf("member rejected: %+v", r)
	}
	if u := user(); u.IdPConfirmedAt == nil || time.Since(*u.IdPConfirmedAt) > time.Minute || u.IdPRejectedAt != nil {
		t.Errorf("member not confirmed: %+v", u)
	}

	// GitHub down: nothing changes, and the user is not confirmed, so the inactivity limit still counts.
	if _, err := h.store.Pool().Exec(ctx, `UPDATE users SET idp_confirmed_at = now() - interval '10 days',
		last_login_at = now() - interval '10 days', created_at = now() - interval '10 days'`); err != nil {
		t.Fatal(err)
	}
	gh.mu.Lock()
	gh.down = true
	gh.mu.Unlock()
	if r := check(); len(r) != 0 || stored() == nil {
		t.Errorf("GitHub down: %+v", r)
	}
	if u := user(); u.IdPRejectedAt != nil || time.Since(*u.IdPConfirmedAt) < 9*24*time.Hour {
		t.Errorf("GitHub down changed the user: %+v", u)
	}
	if why := user().KeyBlock(5*24*time.Hour, time.Now()); why == "" {
		t.Error("the inactivity limit does not apply while GitHub is down")
	}
	gh.mu.Lock()
	gh.down = false
	gh.mu.Unlock()

	// Removed from the allowed organization: rejected, the token revoked and forgotten.
	gh.orgs = []string{"other-org"}
	r := check()
	if len(r) != 1 || r[0].Username != "octo-cat" || r[0].Provider != "github:gh" ||
		!strings.Contains(r[0].Reason, "not a member of an allowed GitHub organization") {
		t.Fatalf("rejections = %+v", r)
	}
	if u := user(); u.IdPRejectedAt == nil || u.KeyBlock(0, time.Now()) == "" {
		t.Errorf("rejected user's keys still work: %+v", u)
	}
	if stored() != nil || revoked() != 1 {
		t.Errorf("after rejection: stored %+v, revoked %d", stored(), revoked())
	}
	if r := check(); len(r) != 0 {
		t.Errorf("rejected twice: %+v", r)
	}

	// Back in the organization, signing in clears the mark; a token revoked at GitHub is a rejection too.
	gh.orgs = []string{"example-org"}
	signIn()
	if u := user(); u.IdPRejectedAt != nil || stored() == nil {
		t.Errorf("after signing in again: %+v", u)
	}
	gh.mu.Lock()
	gh.dead = true
	gh.mu.Unlock()
	if r := check(); len(r) != 1 || r[0].Reason != "the GitHub token was revoked" {
		t.Errorf("revoked token: %+v", r)
	}

	// Turning the check off forgets the stored tokens at the next run.
	gh.mu.Lock()
	gh.dead = false
	gh.mu.Unlock()
	signIn()
	h.sso.github["gh"].cfg.MembershipCheck = false
	if h.sso.RefreshCheckEnabled() {
		t.Error("check still enabled")
	}
	if r := check(); len(r) != 0 || stored() != nil {
		t.Errorf("check off: %+v, stored %+v", r, stored())
	}
	// Without the check, the token is revoked right after sign-in.
	before := revoked()
	signIn()
	if revoked() != before+1 || stored() != nil {
		t.Errorf("without the check: revoked %d -> %d, stored %+v", before, revoked(), stored())
	}

	// The check needs secrets.key.
	if _, err := New(Options{PublicURL: "https://registry.example.org", Key: []byte(strings.Repeat("k", 32)), Store: h.store},
		nil, nil, []GitHubConfig{cfg}); err == nil || !strings.Contains(err.Error(), "membershipCheck needs secrets.key") {
		t.Errorf("without secrets: %v", err)
	}
}

// TestGitHubMembershipCheckUnresolvedUser: after a restart in which an allowedUsers login could not be resolved
// (GitHub rate limits anonymous lookups), the membership check must not reject the users that login admits: not
// knowing is a failed check, which leaves the inactivity limit to apply. Once the login resolves, they are confirmed.
func TestGitHubMembershipCheckUnresolvedUser(t *testing.T) {
	gh := newFakeGitHub(t)
	gh.accounts = map[string]int64{"example-user": 4242}
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedUsers: []string{"example-user"}, MembershipCheck: true}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	ctx := context.Background()
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.user = map[string]any{"id": 4242, "login": "example-user"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Fatalf("login: %d %s", code, body)
	}

	// A restart while GitHub refuses anonymous lookups: the login is unresolved again.
	p := h.sso.github["gh"]
	gh.mu.Lock()
	gh.accounts = nil
	gh.mu.Unlock()
	p.mu.Lock()
	p.users[0].id, p.resolved = 0, time.Time{}
	p.mu.Unlock()
	if _, err := h.store.Pool().Exec(ctx, `UPDATE users SET idp_confirmed_at = now() - interval '10 days'`); err != nil {
		t.Fatal(err)
	}
	before := testutil.ToFloat64(metrics.IdPRefreshFailures.WithLabelValues("github:gh"))
	r, err := h.sso.CheckRefreshTokens(ctx)
	if err != nil || len(r) != 0 {
		t.Fatalf("unresolved login rejected its user: %+v %v", r, err)
	}
	u, _ := h.store.GetUser(ctx, "example-user")
	if u.IdPRejectedAt != nil || time.Since(*u.IdPConfirmedAt) < 9*24*time.Hour {
		t.Errorf("unresolved check changed the user: %+v", u)
	}
	if got := testutil.ToFloat64(metrics.IdPRefreshFailures.WithLabelValues("github:gh")); got != before+1 {
		t.Errorf("failures %v -> %v, want one more", before, got)
	}

	// GitHub answers again: the login resolves and the user is confirmed.
	gh.mu.Lock()
	gh.accounts = map[string]int64{"example-user": 4242}
	gh.mu.Unlock()
	p.mu.Lock()
	p.resolved = time.Time{}
	p.mu.Unlock()
	if r, err := h.sso.CheckRefreshTokens(ctx); err != nil || len(r) != 0 {
		t.Fatalf("after resolving: %+v %v", r, err)
	}
	u, _ = h.store.GetUser(ctx, "example-user")
	if u.IdPConfirmedAt == nil || time.Since(*u.IdPConfirmedAt) > time.Minute {
		t.Errorf("not confirmed after resolving: %+v", u)
	}
}

// TestGitHubMembershipCheckFailedSignIn: when a sign-in fails after the token exchange (here, a disabled account),
// the token is revoked rather than kept or left valid at GitHub.
func TestGitHubMembershipCheckFailedSignIn(t *testing.T) {
	gh := newFakeGitHub(t)
	cfg := GitHubConfig{Name: "gh", ClientID: "stashyard-app", ClientSecret: "app-secret", URL: gh.URL,
		AllowedOrganizations: []string{"example-org"}, MembershipCheck: true}
	h := newHarness(t, gh.Client(), nil, nil, cfg)
	ctx := context.Background()
	gh.user = map[string]any{"id": 4242, "login": "octo-cat"}
	gh.emails = []map[string]any{{"email": "owner@example.com", "primary": true, "verified": true}}
	gh.orgs = []string{"example-org"}
	if code, body := gh.login(t, h); code != http.StatusOK {
		t.Fatalf("login: %d %s", code, body)
	}
	disabled := true
	if _, err := h.store.UpdateUser(ctx, "octo-cat", iam.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	gh.mu.Lock()
	before := gh.revoked
	gh.mu.Unlock()
	if code, _ := gh.login(t, h); code != http.StatusUnauthorized {
		t.Fatalf("disabled account signed in: %d", code)
	}
	gh.mu.Lock()
	after := gh.revoked
	gh.mu.Unlock()
	if after != before+1 {
		t.Errorf("revocations %d -> %d, want the failed sign-in's token revoked", before, after)
	}
}
