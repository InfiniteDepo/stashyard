// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"golang.org/x/oauth2"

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
}

// githubMaxPages bounds the pages of organizations or teams read per login (100 entries a page).
const githubMaxPages = 10

type githubProvider struct {
	s   *SSO
	cfg GitHubConfig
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
	c.AllowedOrganizations, c.AllowedTeams = orgs, teams
	return &githubProvider{s: s, cfg: c}, nil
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
	id, dest, err := p.callback(w, r)
	if err != nil {
		s.fail(w, r, p.source(), id.Username, err)
		return
	}
	s.finish(w, r, p.source(), id, dest)
}

func (p *githubProvider) callback(w http.ResponseWriter, r *http.Request) (iam.ExternalIdentity, string, error) {
	var id iam.ExternalIdentity
	st, err := p.s.takeState(w, r, p.source())
	if err != nil {
		return id, "", err
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return id, "", fmt.Errorf("GitHub returned %s: %s", e, q.Get("error_description"))
	}
	if q.Get("state") != st.State {
		return id, "", errors.New("state mismatch")
	}
	ctx := context.WithValue(r.Context(), oauth2.HTTPClient, p.s.opts.HTTPClient)
	tok, err := p.oauth().Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return id, "", fmt.Errorf("exchange code: %w", err)
	}
	api := githubAPI{p: p, ctx: r.Context(), token: tok.AccessToken}

	var user struct {
		ID    int64  `json:"id"`
		Login string `json:"login"`
		Name  string `json:"name"`
	}
	if err := api.get("/user", &user); err != nil {
		return id, "", err
	}
	if user.ID == 0 || user.Login == "" {
		return id, "", errors.New("GitHub returned no user")
	}
	id.Username = strings.ToLower(user.Login)

	// Only the verified primary address: the profile's public email and unverified addresses are chosen by the
	// user and prove nothing.
	var emails []struct {
		Email    string `json:"email"`
		Primary  bool   `json:"primary"`
		Verified bool   `json:"verified"`
	}
	if err := api.get("/user/emails", &emails); err != nil {
		return id, "", err
	}
	for _, e := range emails {
		if e.Primary && e.Verified {
			id.Email = e.Email
		}
	}
	if id.Email == "" {
		return id, "", errors.New("the GitHub account has no verified primary email address")
	}

	// Organizations and teams become group names, "<org>" and "<org>/<team-slug>", for groups' externalNames.
	var groups []string
	orgs, err := pages[struct {
		Login string `json:"login"`
	}](api, "/user/orgs")
	if err != nil {
		return id, "", err
	}
	for _, o := range orgs {
		groups = append(groups, strings.ToLower(o.Login))
	}
	teams, err := pages[struct {
		Slug         string `json:"slug"`
		Organization struct {
			Login string `json:"login"`
		} `json:"organization"`
	}](api, "/user/teams")
	if err != nil {
		return id, "", err
	}
	var teamNames []string
	for _, t := range teams {
		org := strings.ToLower(t.Organization.Login)
		teamNames = append(teamNames, org+"/"+strings.ToLower(t.Slug))
		if !slices.Contains(groups, org) {
			groups = append(groups, org)
		}
	}
	if a := p.cfg.AllowedOrganizations; len(a) > 0 && !slices.ContainsFunc(groups, func(g string) bool { return slices.Contains(a, g) }) {
		return id, "", fmt.Errorf("%s is not a member of an allowed GitHub organization", user.Login)
	}
	if a := p.cfg.AllowedTeams; len(a) > 0 && !slices.ContainsFunc(teamNames, func(t string) bool { return slices.Contains(a, t) }) {
		return id, "", fmt.Errorf("%s is not a member of an allowed GitHub team", user.Login)
	}

	id.Source = p.source()
	id.ExternalID = strconv.FormatInt(user.ID, 10) // logins can be renamed and reused; ids cannot
	id.DisplayName = user.Name
	id.Groups = append(groups, teamNames...)
	return id, st.ReturnTo, nil
}

// githubAPI calls the GitHub REST API as the signed-in user.
type githubAPI struct {
	p     *githubProvider
	ctx   context.Context //nolint:containedctx // scoped to one callback
	token string
}

// getPage decodes the JSON at u into v and returns the next page's URL from the Link header, if any.
func (a githubAPI) getPage(u string, v any) (string, error) {
	req, err := http.NewRequestWithContext(a.ctx, http.MethodGet, u, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+a.token)
	req.Header.Set("Accept", "application/vnd.github+json")
	req.Header.Set("X-GitHub-Api-Version", "2022-11-28")
	res, err := a.p.s.opts.HTTPClient.Do(req) //nolint:gosec // G704: the operator configures the API URL.
	if err != nil {
		return "", fmt.Errorf("GitHub API: %w", err)
	}
	defer func() { _ = res.Body.Close() }()
	if res.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(res.Body, 64<<10))
		return "", fmt.Errorf("GitHub API %s returned %s", req.URL.Path, res.Status)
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
