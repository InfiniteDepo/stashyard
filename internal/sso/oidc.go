// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"sync"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/oauth2"

	"github.com/infinitedepo/stashyard/internal/iam"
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
	id, dest, err := p.callback(w, r)
	if err != nil {
		s.fail(w, r, method, id.Username, err)
		return
	}
	s.finish(w, r, method, id, dest)
}

func (p *oidcProvider) callback(w http.ResponseWriter, r *http.Request) (iam.ExternalIdentity, string, error) {
	var id iam.ExternalIdentity
	st, err := p.s.takeState(w, r, "oidc:"+p.cfg.Name)
	if err != nil {
		return id, "", err
	}
	q := r.URL.Query()
	if e := q.Get("error"); e != "" {
		return id, "", fmt.Errorf("identity provider returned %s: %s", e, q.Get("error_description"))
	}
	if q.Get("state") != st.State {
		return id, "", errors.New("state mismatch")
	}
	pr, err := p.discover(r.Context())
	if err != nil {
		return id, "", err
	}
	ctx := p.ctx(r.Context())
	tok, err := p.oauth(pr).Exchange(ctx, q.Get("code"), oauth2.VerifierOption(st.Verifier))
	if err != nil {
		return id, "", fmt.Errorf("exchange code: %w", err)
	}
	raw, ok := tok.Extra("id_token").(string)
	if !ok {
		return id, "", errors.New("the provider returned no id_token")
	}
	idt, err := pr.Verifier(&oidc.Config{ClientID: p.cfg.ClientID}).Verify(ctx, raw)
	if err != nil {
		return id, "", fmt.Errorf("verify id_token: %w", err)
	}
	if idt.Nonce != st.Nonce {
		return id, "", errors.New("nonce mismatch")
	}
	var claims map[string]any
	if err := idt.Claims(&claims); err != nil {
		return id, "", err
	}
	str := func(k string) string { v, _ := claims[k].(string); return v }
	id = iam.ExternalIdentity{
		Source:      "oidc:" + p.cfg.Name,
		ExternalID:  idt.Subject,
		Username:    usernameFrom(str(p.cfg.UsernameClaim), str("email"), idt.Subject),
		DisplayName: str("name"),
		Email:       str("email"),
		Groups:      claimStrings(claims[p.cfg.GroupsClaim]),
	}
	return id, st.ReturnTo, nil
}
