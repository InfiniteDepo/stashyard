// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"golang.org/x/oauth2"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// GitHubConfig configures sign-in with a GitHub OAuth app, on github.com or GitHub Enterprise Server. GitHub does
// not speak OpenID Connect for users, so this is plain OAuth 2.0 with PKCE and the REST API.
type GitHubConfig struct {
	// Name identifies the provider in URLs: /api/v1/auth/github/<name>/login. The callback URL to register with the
	// OAuth app is <publicURL>/api/v1/auth/github/<name>/callback. Default "github".
	Name        string `yaml:"name"`
	DisplayName string `yaml:"displayName"`
	ClientID    string `yaml:"clientID"`
	// ClientSecret may be a Key Vault reference, like every secret setting.
	ClientSecret string `yaml:"clientSecret"`
	// ClientSecretFile reads the client secret from a file instead.
	ClientSecretFile string `yaml:"clientSecretFile"`
	// URL is GitHub's web address (default https://github.com); for GitHub Enterprise Server, its address.
	URL string `yaml:"url"`
	// APIURL is the REST API address: default https://api.github.com, or <url>/api/v3 for any other URL.
	APIURL string `yaml:"apiURL"`
	// AllowedOrganizations, if set, admits only members of one of these organizations (logins, case-insensitive).
	AllowedOrganizations []string `yaml:"allowedOrganizations"`
	// AllowedTeams, if set, admits only members of one of these teams, written <org>/<team-slug>. With both lists
	// set, a user must pass both.
	AllowedTeams []string `yaml:"allowedTeams"`
	// AllowedUsers admits these accounts whatever their organizations and teams. Each entry is "<login>:<id>",
	// pinned to the account's numeric id, or "<login>", which the server resolves to the id when it starts. Sign-in
	// matches the id, never the login: a renamed account still matches, and a new account that later takes the
	// login does not. With allowedUsers set, an account must be listed here or pass the organization and team
	// lists (if any are set).
	AllowedUsers []string `yaml:"allowedUsers"`
	// AllowAnyAccount must be set to start a github.com provider with no list: anyone with a GitHub account could
	// then sign in.
	AllowAnyAccount bool `yaml:"allowAnyAccount"`
	// MembershipCheck keeps each user's OAuth token, sealed with secrets.key, instead of revoking it after sign-in,
	// and checks every hour that the account still passes allowedOrganizations, allowedTeams and allowedUsers. An
	// account that no longer does, or whose token was revoked, is rejected: its API keys stop and its sessions end
	// until it signs in again (CheckRefreshTokens). Needs secrets.key.
	MembershipCheck bool `yaml:"membershipCheck"`
}

// errNotAllowed marks an account that the allowed lists do not admit.
var errNotAllowed = errors.New("not allowed")

// githubLoginRE matches a GitHub login: letters, digits and single hyphens, at most 39 characters.
var githubLoginRE = regexp.MustCompile(`^[a-z0-9](?:[a-z0-9]|-[a-z0-9]){0,38}$`)

// githubUser is an allowedUsers entry: id is 0 until the login is resolved.
type githubUser struct {
	login string
	id    int64
}

// githubResolveEvery spaces attempts to resolve allowedUsers logins that could not be resolved yet.
const githubResolveEvery = time.Minute

// githubMaxPages bounds the pages of organizations or teams read per login (100 entries a page).
const githubMaxPages = 10

type githubProvider struct {
	s   *SSO
	cfg GitHubConfig

	mu       sync.Mutex
	users    []githubUser
	resolved time.Time // the last attempt to resolve logins
}

func newGitHub(s *SSO, c GitHubConfig) (*githubProvider, error) {
	if c.Name == "" {
		c.Name = "github"
	}
	if !providerNameRE.MatchString(c.Name) {
		return nil, errors.New("name must be 1-32 characters of a-z, 0-9 and '-'")
	}
	if c.ClientID == "" || c.ClientSecret == "" {
		return nil, errors.New("clientID and clientSecret (or clientSecretFile) are required")
	}
	if c.DisplayName == "" {
		c.DisplayName = "GitHub"
	}
	if c.URL == "" {
		c.URL = "https://github.com"
	}
	c.URL = strings.TrimSuffix(c.URL, "/")
	if u, err := url.Parse(c.URL); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("url %q is not an http(s) URL", c.URL)
	}
	if c.APIURL == "" {
		c.APIURL = "https://api.github.com"
		if c.URL != "https://github.com" {
			c.APIURL = c.URL + "/api/v3"
		}
	}
	c.APIURL = strings.TrimSuffix(c.APIURL, "/")
	if u, err := url.Parse(c.APIURL); err != nil || u.Scheme != "https" && u.Scheme != "http" || u.Host == "" {
		return nil, fmt.Errorf("apiURL %q is not an http(s) URL", c.APIURL)
	}
	orgs, teams := []string{}, []string{}
	for _, o := range c.AllowedOrganizations {
		if o = strings.ToLower(strings.TrimSpace(o)); o == "" || strings.Contains(o, "/") {
			return nil, fmt.Errorf("allowedOrganizations entry %q is not an organization login", o)
		}
		orgs = append(orgs, o)
	}
	for _, t := range c.AllowedTeams {
		org, slug, ok := strings.Cut(strings.ToLower(strings.TrimSpace(t)), "/")
		if !ok || org == "" || slug == "" || strings.Contains(slug, "/") {
			return nil, fmt.Errorf("allowedTeams entry %q must be <org>/<team-slug>", t)
		}
		teams = append(teams, org+"/"+slug)
	}
	var users []githubUser
	for _, e := range c.AllowedUsers {
		login, id, pinned := strings.Cut(strings.ToLower(strings.TrimSpace(e)), ":")
		u := githubUser{login: login}
		if !githubLoginRE.MatchString(login) {
			return nil, fmt.Errorf("allowedUsers entry %q must be <login> or <login>:<id>", e)
		}
		if pinned {
			n, err := strconv.ParseInt(id, 10, 64)
			if err != nil || n <= 0 {
				return nil, fmt.Errorf("allowedUsers entry %q: the id must be a positive number", e)
			}
			u.id = n
		}
		users = append(users, u)
	}
	c.AllowedOrganizations, c.AllowedTeams = orgs, teams
	if c.URL == "https://github.com" && len(orgs)+len(teams)+len(users) == 0 && !c.AllowAnyAccount {
		return nil, errors.New("on github.com, set allowedOrganizations, allowedTeams or allowedUsers, or " +
			"allowAnyAccount: true to let anyone with a GitHub account sign in")
	}
	p := &githubProvider{s: s, cfg: c, users: users}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	p.resolve(ctx)
	return p, nil
}

// resolve looks up the ids of allowedUsers logins that have none yet, at most once a githubResolveEvery. A login
// that cannot be resolved admits nobody until it is.
func (p *githubProvider) resolve(ctx context.Context) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if !p.resolved.IsZero() && time.Since(p.resolved) < githubResolveEvery {
		return
	}
	p.resolved = time.Now()
	for i, u := range p.users {
		if u.id != 0 {
			continue
		}
		var got struct {
			ID    int64  `json:"id"`
			Login string `json:"login"`
			Type  string `json:"type"`
		}
		api := githubAPI{p: p, ctx: ctx}
		if err := api.get("/users/"+url.PathEscape(u.login), &got); err != nil || got.ID <= 0 ||
			!strings.EqualFold(got.Login, u.login) || got.Type != "User" {
			p.s.opts.Logger.Warn("cannot resolve a GitHub allowedUsers login; it admits nobody until it is resolved",
				"provider", p.source(), "login", u.login, "err", err, "type", githubText(got.Type, 32))
			continue
		}
		p.users[i].id = got.ID
		p.s.opts.Logger.Info("resolved a GitHub allowedUsers login; pin it in the configuration as login:id",
			"provider", p.source(), "login", u.login, "id", got.ID, "entry", fmt.Sprintf("%s:%d", u.login, got.ID))
	}
}

// unresolved reports whether an allowedUsers login has no account id yet.
func (p *githubProvider) unresolved() bool {
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.users, func(u githubUser) bool { return u.id == 0 })
}

// passesLists reports whether an account fails the organization and team lists (with allowedUsers set and neither
// list, every account not in allowedUsers fails them); nil if it passes.
func (p *githubProvider) passesLists(user githubAccount, orgs, teams []string) error {
	allowedOrgs, allowedTeams := p.cfg.AllowedOrganizations, p.cfg.AllowedTeams
	if len(p.users) > 0 && len(allowedOrgs)+len(allowedTeams) == 0 {
		return httpx.Publicf("%s is %w: not an allowed GitHub account", user.Login, errNotAllowed)
	}
	if len(allowedOrgs) > 0 && !slices.ContainsFunc(orgs, func(o string) bool { return slices.Contains(allowedOrgs, o) }) {
		return httpx.Publicf("%s is %w: not a member of an allowed GitHub organization", user.Login, errNotAllowed)
	}
	if len(allowedTeams) > 0 && !slices.ContainsFunc(teams, func(t string) bool { return slices.Contains(allowedTeams, t) }) {
		return httpx.Publicf("%s is %w: not a member of an allowed GitHub team", user.Login, errNotAllowed)
	}
	return nil
}

// allowedUser reports whether the account with this id is in allowedUsers.
func (p *githubProvider) allowedUser(ctx context.Context, id int64) bool {
	p.mu.Lock()
	unresolved := slices.ContainsFunc(p.users, func(u githubUser) bool { return u.id == 0 })
	p.mu.Unlock()
	if unresolved {
		p.resolve(ctx)
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	return slices.ContainsFunc(p.users, func(u githubUser) bool { return u.id == id })
}

func (p *githubProvider) source() string { return "github:" + p.cfg.Name }

func (p *githubProvider) oauth() *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		Endpoint: oauth2.Endpoint{AuthURL: p.cfg.URL + "/login/oauth/authorize",
			TokenURL: p.cfg.URL + "/login/oauth/access_token", AuthStyle: oauth2.AuthStyleInParams},
		RedirectURL: p.s.opts.PublicURL + "/api/v1/auth/github/" + p.cfg.Name + "/callback",
		// read:user and user:email for the profile and verified addresses, read:org for organizations and teams.
		Scopes: []string{"read:user", "user:email", "read:org"},
	}
}

func (s *SSO) githubLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.github[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	st := loginState{Provider: p.source(), State: randomString(), Verifier: oauth2.GenerateVerifier(), ReturnTo: returnTo(r)}
	s.setState(w, st, false)
	http.Redirect(w, r, p.oauth().AuthCodeURL(st.State, oauth2.S256ChallengeOption(st.Verifier)), http.StatusFound)
}

func (s *SSO) githubCallback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.github[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	id, dest, token, err := p.callback(w, r)
	if token != "" && (err != nil || !p.cfg.MembershipCheck) {
		// The token was needed for this sign-in only.
		githubAPI{p: p, ctx: r.Context(), token: token}.revoke()
	}
	if err != nil {
		s.fail(w, r, p.source(), id.Username, err)
		return
	}
	kept := false
	s.finish(w, r, p.source(), id, dest, func(ctx context.Context, u *iam.User) error {
		err := p.keepToken(ctx, u, token)
		kept = err == nil
		return err
	})
	if !kept && p.cfg.MembershipCheck {
		// The sign-in failed before the token could be stored (a disabled account, say): it is of no further use.
		githubAPI{p: p, ctx: r.Context(), token: token}.revoke()
	}
}

// keepToken stores the user's new OAuth token, sealed, for the membership check, and revokes the one it replaces.
// Without the check, it forgets (and revokes) a token kept while the check was on.
func (p *githubProvider) keepToken(ctx context.Context, u *iam.User, token string) error {
	old, err := p.s.opts.Store.GetRefreshToken(ctx, u.ID)
	if err != nil && !errors.Is(err, iam.ErrNotFound) {
		return err
	}
	if !p.cfg.MembershipCheck {
		if old == nil || old.Provider != p.source() {
			return nil
		}
		if err := p.s.opts.Store.DeleteRefreshToken(ctx, u.ID); err != nil {
			return err
		}
	} else {
		sealed, err := p.s.opts.Secrets.Seal(token)
		if err != nil {
			return err
		}
		if err := p.s.opts.Store.PutRefreshToken(ctx, u.ID, p.source(), sealed); err != nil {
			return err
		}
	}
	if old != nil && old.Provider == p.source() && p.s.opts.Secrets != nil {
		if prev, err := p.s.opts.Secrets.Open(old.Sealed); err == nil && prev != token {
			githubAPI{p: p, ctx: ctx, token: prev}.revoke()
		}
	}
	return nil
}

// callback completes a sign-in and returns the identity, where to go next, and the OAuth token, which the caller
// revokes or keeps.
func (p *githubProvider) callback(w http.ResponseWriter, r *http.Request) (iam.ExternalIdentity, string, string, error) {
	var id iam.ExternalIdentity
	st, err := p.s.takeState(w, r, p.source())
	if err != nil {
		return id, "", "", err
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		// The description is GitHub's (or an attacker's) text: logged, shortened, never echoed in the response.
		p.s.opts.Logger.Info("GitHub sign-in not completed", "provider", p.source(), "error", githubText(e, 64),
			"description", githubText(q.Get("error_description"), 200))
		if e == "access_denied" {
			return id, "", "", httpx.Public(errors.New("access to the GitHub account was not granted"))
		}
		return id, "", "", httpx.Public(errors.New("GitHub did not complete the sign-in"))
	}
	if q.Get("state") != st.State {
		return id, "", "", httpx.Public(errors.New("state mismatch"))
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, p.s.opts.HTTPClient)
	tok, err := p.oauth().Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return id, "", "", fmt.Errorf("exchange code: %w", err)
	}
	api := githubAPI{p: p, ctx: r.Context(), token: tok.AccessToken}
	id, err = p.identity(api)
	return id, st.ReturnTo, tok.AccessToken, err
}

// githubAccount is the signed-in account, from GET /user.
type githubAccount struct {
	ID    int64  `json:"id"`
	Login string `json:"login"`
	Name  string `json:"name"`
}

func (a githubAPI) account() (githubAccount, error) {
	var user githubAccount
	if err := a.get("/user", &user); err != nil {
		return user, err
	}
	if user.ID == 0 || user.Login == "" {
		return user, errors.New("GitHub returned no user")
	}
	return user, nil
}

// identity reads the account behind api's token and checks it against the allowed lists.
func (p *githubProvider) identity(api githubAPI) (iam.ExternalIdentity, error) {
	var id iam.ExternalIdentity
	user, err := api.account()
	if err != nil {
		return id, err
	}
	id.Username = strings.ToLower(user.Login)

	// Only the verified primary address: the profile's public email and unverified addresses are chosen by the
	// user and prove nothing.
	emails, err := pages[struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}](api, "/user/emails")
	if err != nil {
		return id, err
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			id.Email = e.Email
		}
	}
	if id.Email == "" {
		return id, httpx.Public(errors.New("the GitHub account has no verified primary email address"))
	}
	groups, err := p.admit(api, user)
	if err != nil {
		return id, err
	}
	id.Source = p.source()
	id.ExternalID = strconv.FormatInt(user.ID, 10) // logins can be renamed and reused; ids cannot
	id.DisplayName = user.Name
	id.Groups = groups
	return id, nil
}

// admit reads the account's organizations and teams, checks them against the allowed lists, and returns the
// group names they map to. An account the lists do not admit is an errNotAllowed error.
func (p *githubProvider) admit(api githubAPI, user githubAccount) ([]string, error) {

	// Organizations and teams are read to check the allowed lists, and only allowed ones become group names, under
	// the provider's own namespace: "github:<provider>:<org>" and "github:<provider>:<org>/<team-slug>". Group
	// external names are shared with OIDC, SAML and LDAP, and anyone can create a GitHub organization of any name,
	// so neither a foreign org nor a bare org name may ever match another provider's group.
	orgList, err := pages[struct {
		Login string `json:"login"`
	}](api, "/user/orgs")
	if err != nil {
		return nil, err
	}
	var orgs []string
	for _, o := range orgList {
		orgs = append(orgs, strings.ToLower(o.Login))
	}
	teamList, err := pages[struct {
		Slug         string `json:"slug"`
		Organization struct {
			Login string `json:"login"`
		} `json:"organization"`
	}](api, "/user/teams")
	if err != nil {
		return nil, err
	}
	var teams []string
	for _, t := range teamList {
		org := strings.ToLower(t.Organization.Login)
		teams = append(teams, org+"/"+strings.ToLower(t.Slug))
		if !slices.Contains(orgs, org) {
			orgs = append(orgs, org)
		}
	}
	allowedOrgs, allowedTeams := p.cfg.AllowedOrganizations, p.cfg.AllowedTeams
	// An account in allowedUsers is admitted by its id. Any other account must pass the organization and team
	// lists; with allowedUsers set and neither list, there is nothing else to pass.
	if len(p.users) == 0 || !p.allowedUser(api.ctx, user.ID) {
		// While an allowedUsers login is unresolved (GitHub unreachable or rate limited), the account may be the one
		// it names: that is not a verdict. Sign-in is refused, and the membership check counts a failure, so the
		// inactivity limit applies instead of a rejection.
		if err := p.passesLists(user, orgs, teams); err != nil {
			if p.unresolved() {
				return nil, httpx.Publicf("cannot tell whether %s is allowed: an allowedUsers login is not resolved yet", user.Login)
			}
			return nil, err
		}
	}
	prefix := p.source() + ":"
	var groups []string
	for _, o := range orgs {
		if slices.Contains(allowedOrgs, o) {
			groups = append(groups, prefix+o)
		}
	}
	for _, t := range teams {
		org, _, _ := strings.Cut(t, "/")
		if slices.Contains(allowedTeams, t) || slices.Contains(allowedOrgs, org) {
			groups = append(groups, prefix+t)
		}
	}

	return groups, nil
}

// check asks GitHub, with the user's stored OAuth token, whether the account still passes the allowed lists. It
// returns why the user is rejected, or "" if they pass; an error means GitHub could not tell (down, rate limited)
// and changes nothing.
func (p *githubProvider) check(ctx context.Context, t iam.RefreshToken, token string) (string, error) {
	api := githubAPI{p: p, ctx: ctx, token: token}
	user, err := api.account()
	var se *githubStatusError
	if errors.As(err, &se) && se.status == http.StatusUnauthorized {
		return "the GitHub token was revoked", nil
	}
	if err != nil {
		return "", err
	}
	if strconv.FormatInt(user.ID, 10) != t.ExternalID {
		return "the GitHub token belongs to another account", nil
	}
	if _, err := p.admit(api, user); errors.Is(err, errNotAllowed) {
		return githubText(err.Error(), 200), nil
	} else if err != nil {
		return "", err
	}
	return "", nil
}

// githubStatusError is a GitHub API response other than 200 OK.
type githubStatusError struct {
	path   string
	status int
	text   string
}

func (e *githubStatusError) Error() string {
	return fmt.Sprintf("GitHub API %s returned %s", e.path, e.text)
}

// githubAPI calls the GitHub REST API as the signed-in user, or anonymously without a token.
type githubAPI struct {
	p     *githubProvider
	ctx   context.Context //nolint:containedctx // scoped to one callback
	token string
}

// revoke deletes the OAuth token, which is needed for one sign-in only. Best effort: GitHub expires unused tokens
// anyway.
func (a githubAPI) revoke() {
	body, _ := json.Marshal(map[string]string{"access_token": a.token})
	ctx, cancel := context.WithTimeout(context.WithoutCancel(a.ctx), 10*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodDelete,
		a.p.cfg.APIURL+"/applications/"+url.PathEscape(a.p.cfg.ClientID)+"/token", bytes.NewReader(body))
	if err != nil {
		return
	}
	req.SetBasicAuth(a.p.cfg.ClientID, a.p.cfg.ClientSecret)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("Content-Type", "application/json")
	res, err := a.p.s.opts.HTTPClient.Do(req) //nolint:gosec // G704: the operator configures the API URL.
	if err != nil {
		a.p.s.opts.Logger.Debug("revoke GitHub token", "err", err)
		return
	}
	_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
	_ = res.Body.Close()
	if res.StatusCode != http.StatusNoContent {
		a.p.s.opts.Logger.Debug("revoke GitHub token", "status", res.Status)
	}
}

// githubText shortens text from GitHub for logs and drops control characters.
func githubText(s string, limit int) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > limit {
		s = string(r[:limit]) + "…"
	}
	return s
}

// getPage decodes the JSON at u into v and returns the next page's URL from the Link header, if any.
func (a githubAPI) getPage(u string, v any) (string, error) {
	req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	if a.token != "" {
		req.Header.Set("Authorization", "Bearer "+a.token)
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := a.p.s.opts.HTTPClient.Do(req) //nolint:gosec // G704: the operator configures the API URL.
	if err != nil {
		return "", fmt.Errorf("GitHub API: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		return "", &githubStatusError{path: req.URL.Path, status: res.StatusCode, text: res.Status}
	}
	if err := json.NewDecoder(io.LimitReader(res.Body, 4<<20)).Decode(v); err != nil {
		return "", fmt.Errorf("GitHub API %s: %w", req.URL.Path, err)
	}
	return nextLink(res.Header.Get("Link")), nil
}

func (a githubAPI) get(path string, v any) error {
	_, err := a.getPage(a.p.cfg.APIURL+path, v)
	return err
}

// pages reads every page of a list (up to githubMaxPages), following Link headers that stay on the API's host.
func pages[T any](a githubAPI, path string) ([]T, error) {
	base, _ := url.Parse(a.p.cfg.APIURL)
	next := a.p.cfg.APIURL + path + "?per_page=100"
	var out []T
	for range githubMaxPages {
		var page []T
		n, err := a.getPage(next, &page)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if n == "" {
			return out, nil
		}
		u, err := url.Parse(n)
		if err != nil || u.Scheme != base.Scheme || u.Host != base.Host {
			return nil, fmt.Errorf("GitHub API %s: next page %q is not on %s", path, n, base.Host)
		}
		next = n
	}
	return nil, fmt.Errorf("GitHub API %s: more than %d pages", path, githubMaxPages)
}

// nextLink returns the rel="next" URL of an RFC 8288 Link header.
func nextLink(h string) string {
	for _, part := range strings.Split(h, ",") {
		target, params, ok := strings.Cut(strings.TrimSpace(part), ";")
		if !ok || !strings.HasPrefix(target, "<") || !strings.HasSuffix(target, ">") {
			continue
		}
		for _, p := range strings.Split(params, ";") {
			if k, v, _ := strings.Cut(strings.TrimSpace(p), "="); k == "rel" && strings.Trim(v, `"`) == "next" {
				return target[1 : len(target)-1]
			}
		}
	}
	return ""
}
