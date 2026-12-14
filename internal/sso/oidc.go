// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// OIDCConfig configures an OpenID Connect provider (Entra ID, Google, Okta, Keycloak and any other compliant
// provider). GitHub, which has no OIDC for users, has its own GitHubConfig.
type OIDCConfig struct {
	// Name identifies the provider in URLs: /api/v1/auth/oidc/<name>/login. The redirect URI to register with the
	// provider is <publicURL>/api/v1/auth/oidc/<name>/callback.
	Name         string `yaml:"name"`
	DisplayName  string `yaml:"displayName"`
	Issuer       string `yaml:"issuer"`
	ClientID     string `yaml:"clientID"`
	ClientSecret string `yaml:"clientSecret"`
	// ClientSecretFile reads the client secret from a file instead.
	ClientSecretFile string   `yaml:"clientSecretFile"`
	Scopes           []string `yaml:"scopes"`
	// UsernameClaim names the claim used as the Stashyard username (default preferred_username, then email).
	UsernameClaim string `yaml:"usernameClaim"`
	// GroupsClaim names the claim holding group names or ids (default groups).
	GroupsClaim string `yaml:"groupsClaim"`
	// SCIMUserNameClaim names the claim whose value equals the userName SCIM provisioning gives the user
	// (docs/how-to/scim.md): a user SCIM created without an externalId matching the sub or oid claim is found by it
	// at their first sign-in. Unset (the default), SCIM users are bound by externalId only. Choose a claim users
	// cannot change themselves.
	SCIMUserNameClaim string `yaml:"scimUserNameClaim"`
	// RefreshCheck keeps each user's refresh token (sealed) and refreshes it every hour, to learn when the provider
	// no longer knows the user: their API keys then stop working until they sign in again. It adds the
	// offline_access scope.
	RefreshCheck bool `yaml:"refreshCheck"`
}

var providerNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)

type oidcProvider struct {
	s   *SSO
	cfg OIDCConfig

	mu       sync.Mutex
	provider *oidc.Provider
}

func newOIDC(s *SSO, c OIDCConfig) (*oidcProvider, error) {
	if !providerNameRE.MatchString(c.Name) {
		return nil, errors.New("name must be 1-32 characters of a-z, 0-9 and '-'")
	}
	if c.Issuer == "" || c.ClientID == "" {
		return nil, errors.New("issuer and clientID are required")
	}
	if c.DisplayName == "" {
		c.DisplayName = c.Name
	}
	if len(c.Scopes) == 0 {
		c.Scopes = []string{oidc.ScopeOpenID, "profile", "email"}
	}
	if c.UsernameClaim == "" {
		c.UsernameClaim = "preferred_username"
	}
	if c.GroupsClaim == "" {
		c.GroupsClaim = "groups"
	}
	if c.RefreshCheck && !slices.Contains(c.Scopes, oidc.ScopeOfflineAccess) {
		c.Scopes = append(slices.Clip(c.Scopes), oidc.ScopeOfflineAccess)
	}
	return &oidcProvider{s: s, cfg: c}, nil
}

func (p *oidcProvider) ctx(ctx context.Context) context.Context {
	ctx = oidc.ClientContext(ctx, p.s.opts.HTTPClient)
	return context.WithValue(ctx, oauth2.HTTPClient, p.s.opts.HTTPClient)
}

// discover fetches the provider's configuration once, retrying on later logins if it fails.
func (p *oidcProvider) discover(ctx context.Context) (*oidc.Provider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.provider != nil {
		return p.provider, nil
	}
	pr, err := oidc.NewProvider(p.ctx(ctx), p.cfg.Issuer)
	if err != nil {
		return nil, fmt.Errorf("discover %s: %w", p.cfg.Issuer, err)
	}
	p.provider = pr
	return pr, nil
}

func (p *oidcProvider) oauth(pr *oidc.Provider) *oauth2.Config {
	return &oauth2.Config{
		ClientID:     p.cfg.ClientID,
		ClientSecret: p.cfg.ClientSecret,
		Endpoint:     pr.Endpoint(),
		RedirectURL:  p.s.opts.PublicURL + "/api/v1/auth/oidc/" + p.cfg.Name + "/callback",
		Scopes:       p.cfg.Scopes,
	}
}

func (s *SSO) oidcLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.oidc[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	pr, err := p.discover(r.Context())
	if err != nil {
		s.fail(w, r, "oidc:"+p.cfg.Name, "", err)
		return
	}
	st := loginState{Provider: "oidc:" + p.cfg.Name, State: randomString(), Nonce: randomString(),
		Verifier: oauth2.GenerateVerifier(), ReturnTo: returnTo(r)}
	s.setState(w, st, false)
	http.Redirect(w, r, p.oauth(pr).AuthCodeURL(st.State, oauth2.S256ChallengeOption(st.Verifier), oidc.Nonce(st.Nonce)), http.StatusFound)
}

func (s *SSO) oidcCallback(w http.ResponseWriter, r *http.Request) {
	p, ok := s.oidc[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	method := "oidc:" + p.cfg.Name
	id, dest, refresh, err := p.callback(w, r)
	if err != nil {
		s.fail(w, r, method, id.Username, err)
		return
	}
	var keep func(context.Context, *iam.User) error
	if p.cfg.RefreshCheck {
		keep = func(ctx context.Context, u *iam.User) error {
			if refresh == "" {
				s.opts.Logger.Warn("the identity provider issued no refresh token; this user is not checked until their next sign-in",
					"provider", method, "user", u.Username)
				return s.opts.Store.DeleteRefreshToken(ctx, u.ID)
			}
			sealed, err := s.opts.Secrets.Seal(refresh)
			if err != nil {
				return err
			}
			return s.opts.Store.PutRefreshToken(ctx, u.ID, method, sealed)
		}
	}
	s.finish(w, r, method, id, dest, keep)
}

// callback completes a sign-in and returns the identity, where to go next, and the refresh token, if any.
func (p *oidcProvider) callback(w http.ResponseWriter, r *http.Request) (iam.ExternalIdentity, string, string, error) {
	var id iam.ExternalIdentity
	st, err := p.s.takeState(w, r, "oidc:"+p.cfg.Name)
	if err != nil {
		return id, "", "", err
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return id, "", "", httpx.Publicf("identity provider returned %s: %s", e, q.Get("error_description"))
	}
	if q.Get("state") != st.State {
		return id, "", "", httpx.Public(errors.New("state mismatch"))
	}
	pr, err := p.discover(r.Context())
	if err != nil {
		return id, "", "", err
	}
	ctx := p.ctx(r.Context())
	tok, err := p.oauth(pr).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return id, "", "", fmt.Errorf("exchange code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return id, "", "", httpx.Public(errors.New("the provider returned no id_token"))
	}
	idt, err := pr.Verifier(&oidc.Config{ClientID: p.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return id, "", "", fmt.Errorf("verify id_token: %w", err)
	}
	if idt.Nonce != st.Nonce {
		return id, "", "", httpx.Public(errors.New("nonce mismatch"))
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return id, "", "", err
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	id = iam.ExternalIdentity{
		Source:      "oidc:" + p.cfg.Name,
		ExternalID:  idt.Subject,
		Username:    usernameFrom(str(p.cfg.UsernameClaim), str("email"), idt.Subject),
		DisplayName: str("name"),
		Email:       str("email"),
		Groups:      claimStrings(claims[p.cfg.GroupsClaim]),
		SubjectIDs:  []string{idt.Subject, str("oid")},
	}
	if p.cfg.SCIMUserNameClaim != "" {
		id.UserNameKey = str(p.cfg.SCIMUserNameClaim)
	}
	return id, st.ReturnTo, tok.RefreshToken, nil
}

// Rejection is a user whose identity provider refused to refresh their token.
type Rejection struct {
	Username, Provider, Reason string
}

// RefreshCheckEnabled reports whether any provider checks its users periodically: an OIDC provider with
// refreshCheck or a GitHub provider with membershipCheck.
func (s *SSO) RefreshCheckEnabled() bool {
	return len(s.checkedProviders()) > 0
}

// checkedProviders lists the sources of the providers that check their users periodically.
func (s *SSO) checkedProviders() []string {
	out := []string{}
	for _, p := range s.oidc {
		if p.cfg.RefreshCheck {
			out = append(out, "oidc:"+p.cfg.Name)
		}
	}
	for _, p := range s.github {
		if p.cfg.MembershipCheck {
			out = append(out, p.source())
		}
	}
	return out
}

// CheckRefreshTokens asks the identity providers whether the users with a stored token still pass (requirements
// §7.2, users removed at the identity provider). For OIDC providers with refreshCheck it refreshes each stored
// refresh token: a provider that answers invalid_grant no longer honours the user's sign-in (removed, disabled, or
// the grant revoked or expired). For GitHub providers with membershipCheck it reads the account's organizations and
// teams with the stored OAuth token: an account that no longer passes the allowed lists, or whose token was
// revoked, is refused (and the token revoked). A refused user is marked rejected, which stops their API keys and
// ends their sessions until they sign in again. A user who passes is confirmed (and a rotated refresh token
// stored). Any other failure (the provider down, a network error, a rate limit) is logged and counted
// (stashyard_idp_refresh_failures_total) and leaves the user unconfirmed, so the inactivity limit
// (auth.tokens.ssoInactivityLimit) still applies to them: the check fails closed. One user's failure never stops
// the others; only a failure to read the stored tokens is returned, as retrying the whole run would rotate
// everyone's tokens again.
func (s *SSO) CheckRefreshTokens(ctx context.Context) ([]Rejection, error) {
	tokens, err := s.opts.Store.RefreshTokens(ctx, s.checkedProviders())
	if err != nil {
		return nil, err
	}
	var (
		rejected  []Rejection
		confirmed []int64
	)
	failed := func(t iam.RefreshToken, msg string, err error) {
		metrics.IdPRefreshFailures.WithLabelValues(t.Provider).Inc()
		s.opts.Logger.Warn("identity provider check: "+msg, "provider", t.Provider, "user", t.Username, "err", err)
	}
	// The user may sign in while their token is being checked, which stores a new token: the check's verdict on
	// the old one then neither rejects them nor overwrites the new one.
	reject := func(t iam.RefreshToken, reason string) bool {
		ok, err := s.opts.Store.RejectExternalUserToken(ctx, t.UserID, t.Sealed)
		if err != nil {
			failed(t, "cannot record the rejection", err)
			return false
		}
		if !ok {
			s.opts.Logger.Info("identity provider check: the user signed in during the check; not rejected",
				"provider", t.Provider, "user", t.Username)
			return false
		}
		rejected = append(rejected, Rejection{Username: t.Username, Provider: t.Provider, Reason: reason})
		return true
	}
	confirm := func(t iam.RefreshToken, sealed string) {
		ok, err := s.opts.Store.ReplaceRefreshToken(ctx, t.UserID, t.Sealed, sealed)
		if err != nil {
			failed(t, "cannot store the checked token", err)
			return
		}
		if ok { // otherwise a sign-in just confirmed the user and stored its own token
			confirmed = append(confirmed, t.UserID)
		}
	}
	for _, t := range tokens {
		if name, ok := strings.CutPrefix(t.Provider, "github:"); ok {
			p := s.github[name]
			token, err := s.opts.Secrets.Open(t.Sealed)
			if err != nil {
				failed(t, "cannot open the stored GitHub token", err)
				continue
			}
			why, err := p.check(ctx, t, token)
			switch {
			case err != nil:
				failed(t, "GitHub membership check failed", err)
			case why != "":
				if reject(t, why) {
					githubAPI{p: p, ctx: ctx, token: token}.revoke()
				}
			default:
				confirm(t, t.Sealed)
			}
			continue
		}
		p := s.oidc[strings.TrimPrefix(t.Provider, "oidc:")]
		refresh, err := s.opts.Secrets.Open(t.Sealed)
		if err != nil {
			failed(t, "cannot open the stored refresh token", err)
			continue
		}
		pr, err := p.discover(ctx)
		if err != nil {
			failed(t, "provider discovery failed", err)
			continue
		}
		tok, err := p.oauth(pr).TokenSource(p.ctx(ctx), &oauth2.Token{RefreshToken: refresh}).Token()
		var re *oauth2.RetrieveError
		switch {
		case errors.As(err, &re) && re.ErrorCode == "invalid_grant":
			reason := "invalid_grant"
			if d := sanitize(re.ErrorDescription); d != "" {
				reason += ": " + d
			}
			reject(t, reason)
		case err != nil:
			failed(t, "refresh failed", err)
		default:
			sealed := t.Sealed
			if tok.RefreshToken != "" && tok.RefreshToken != refresh { // rotated: the old one no longer works
				if sealed, err = s.opts.Secrets.Seal(tok.RefreshToken); err != nil {
					failed(t, "cannot seal the rotated refresh token", err)
					continue
				}
			}
			confirm(t, sealed)
		}
	}
	if err := s.opts.Store.ConfirmExternalUsers(ctx, confirmed); err != nil {
		s.opts.Logger.Warn("identity provider check: cannot record confirmations", "err", err)
	}
	return rejected, nil
}

// sanitize shortens a provider's error text for logs and the audit log, dropping control characters.
func sanitize(s string) string {
	s = strings.Map(func(r rune) rune {
		if r < 0x20 || r == 0x7f {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > 200 {
		s = string(r[:200]) + "…"
	}
	return strings.TrimSpace(s)
}
