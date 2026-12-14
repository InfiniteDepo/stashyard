// SPDX-License-Identifier: Apache-2.0

// Package sso signs users in through external identity providers, OpenID Connect, SAML 2.0 and GitHub OAuth apps,
// and exchanges CI
// OIDC tokens for short-lived keys (keyless CI). Users and their group memberships are created or refreshed in
// package iam at each login; a successful login starts an ordinary portal session.
package sso

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// Options are the collaborators of the SSO handlers.
type Options struct {
	// PublicURL is the externally visible base URL of the cluster, e.g. "https://registry.example.org".
	PublicURL string
	// Key signs the short-lived state carried through the identity provider round trip. Every node must use the
	// same key.
	Key   []byte
	Store *iam.Store
	// StartSession signs the user in: it creates a session and sets the cookie.
	StartSession func(w http.ResponseWriter, r *http.Request, u *iam.User, method string) error
	// Audit records a login attempt.
	Audit func(r *http.Request, actor, action, target string, success bool, details map[string]any)
	// Secrets seals the OIDC refresh tokens kept for providers with refreshCheck, and the GitHub OAuth tokens kept
	// for providers with membershipCheck; required by them.
	Secrets Sealer
	// HTTPClient reaches identity providers; nil means http.DefaultClient.
	HTTPClient *http.Client
	Logger     *slog.Logger
}

// Sealer encrypts secrets kept in the database (secret.Box).
type Sealer interface {
	Seal(plaintext string) (string, error)
	Open(sealed string) (string, error)
}

// Provider describes a configured identity provider for the portal's login page.
type Provider struct {
	Name        string `json:"name"`
	Type        string `json:"type"`
	DisplayName string `json:"displayName"`
	LoginURL    string `json:"loginURL"`
}

// SSO serves the login endpoints of every configured provider.
type SSO struct {
	opts   Options
	oidc   map[string]*oidcProvider
	saml   map[string]*samlProvider
	github map[string]*githubProvider
	order  []Provider
}

// New prepares the configured providers. Identity providers are contacted lazily, so a provider that is down does
// not stop the node from starting.
func New(opts Options, oidcs []OIDCConfig, samls []SAMLConfig, githubs []GitHubConfig) (*SSO, error) {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.HTTPClient == nil {
		opts.HTTPClient = &http.Client{Timeout: 30 * time.Second}
	}
	s := &SSO{opts: opts, oidc: map[string]*oidcProvider{}, saml: map[string]*samlProvider{},
		github: map[string]*githubProvider{}}
	if len(oidcs)+len(samls)+len(githubs) == 0 {
		return s, nil
	}
	if len(opts.Key) < 32 {
		return nil, errors.New("single sign-on needs secrets.key (STASHYARD_SECRETS_KEY) to protect login state")
	}
	u, err := url.Parse(opts.PublicURL)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
		return nil, fmt.Errorf("single sign-on needs server.publicURL (STASHYARD_PUBLIC_URL), got %q", opts.PublicURL)
	}
	s.opts.PublicURL = strings.TrimSuffix(opts.PublicURL, "/")
	seen := map[string]bool{}
	for _, c := range oidcs {
		if seen[c.Name] {
			return nil, fmt.Errorf("identity provider name %q is used twice", c.Name)
		}
		seen[c.Name] = true
		p, err := newOIDC(s, c)
		if err != nil {
			return nil, fmt.Errorf("oidc provider %q: %w", c.Name, err)
		}
		if c.RefreshCheck && opts.Secrets == nil {
			return nil, fmt.Errorf("oidc provider %q: refreshCheck needs secrets.key to keep refresh tokens", c.Name)
		}
		s.oidc[c.Name] = p
		s.order = append(s.order, Provider{Name: c.Name, Type: "oidc", DisplayName: c.DisplayName,
			LoginURL: "/api/v1/auth/oidc/" + c.Name + "/login"})
	}
	for _, c := range samls {
		if seen[c.Name] {
			return nil, fmt.Errorf("identity provider name %q is used twice", c.Name)
		}
		seen[c.Name] = true
		p, err := newSAML(s, c)
		if err != nil {
			return nil, fmt.Errorf("saml provider %q: %w", c.Name, err)
		}
		s.saml[c.Name] = p
		s.order = append(s.order, Provider{Name: c.Name, Type: "saml", DisplayName: c.DisplayName,
			LoginURL: "/api/v1/auth/saml/" + c.Name + "/login"})
	}
	for _, c := range githubs {
		p, err := newGitHub(s, c)
		if err != nil {
			return nil, fmt.Errorf("github provider %q: %w", c.Name, err)
		}
		if c.MembershipCheck && opts.Secrets == nil {
			return nil, fmt.Errorf("github provider %q: membershipCheck needs secrets.key to keep OAuth tokens", p.cfg.Name)
		}
		if seen[p.cfg.Name] {
			return nil, fmt.Errorf("identity provider name %q is used twice", p.cfg.Name)
		}
		seen[p.cfg.Name] = true
		s.github[p.cfg.Name] = p
		s.order = append(s.order, Provider{Name: p.cfg.Name, Type: "github", DisplayName: p.cfg.DisplayName,
			LoginURL: "/api/v1/auth/github/" + p.cfg.Name + "/login"})
	}
	return s, nil
}

// SCIMSource returns the user source ("oidc:<name>" or "saml:<name>") of the OIDC or SAML provider name, the
// providers SCIM provisioning works with, and whether there is one.
func (s *SSO) SCIMSource(name string) (string, bool) {
	if _, ok := s.oidc[name]; ok {
		return "oidc:" + name, true
	}
	if _, ok := s.saml[name]; ok {
		return "saml:" + name, true
	}
	return "", false
}

// Providers lists the configured identity providers.
func (s *SSO) Providers() []Provider {
	if s.order == nil {
		return []Provider{}
	}
	return s.order
}

// Register adds the login routes to mux.
func (s *SSO) Register(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/oidc/{name}/login", s.oidcLogin)
	mux.HandleFunc("GET /api/v1/auth/oidc/{name}/callback", s.oidcCallback)
	mux.HandleFunc("GET /api/v1/auth/saml/{name}/metadata", s.samlMetadata)
	mux.HandleFunc("GET /api/v1/auth/saml/{name}/login", s.samlLogin)
	mux.HandleFunc("POST /api/v1/auth/saml/{name}/acs", s.samlACS)
	mux.HandleFunc("GET /api/v1/auth/github/{name}/login", s.githubLogin)
	mux.HandleFunc("GET /api/v1/auth/github/{name}/callback", s.githubCallback)
}

// secure reports whether cookies must be Secure: always when the public URL is https.
func (s *SSO) secure() bool { return strings.HasPrefix(s.opts.PublicURL, "https://") }

// stateCookie carries the login state through the identity provider round trip. Its value is signed, so it cannot
// be forged, and bound to the browser that started the login.
const stateCookie = "stashyard_sso"

type loginState struct {
	Provider string `json:"p"`
	State    string `json:"s"`
	Nonce    string `json:"n,omitempty"`
	Verifier string `json:"v,omitempty"`
	ReturnTo string `json:"r"`
	Expires  int64  `json:"e"`
}

func (s *SSO) sign(v loginState) string {
	b, _ := json.Marshal(v)
	payload := base64.RawURLEncoding.EncodeToString(b)
	m := hmac.New(sha256.New, s.opts.Key)
	m.Write([]byte("sso-state\x00" + payload))
	return payload + "." + base64.RawURLEncoding.EncodeToString(m.Sum(nil))
}

func (s *SSO) verify(raw string) (loginState, error) {
	payload, sig, ok := strings.Cut(raw, ".")
	if !ok {
		return loginState{}, httpx.Public(errors.New("malformed login state"))
	}
	m := hmac.New(sha256.New, s.opts.Key)
	m.Write([]byte("sso-state\x00" + payload))
	got, err := base64.RawURLEncoding.DecodeString(sig)
	if err != nil || !hmac.Equal(got, m.Sum(nil)) {
		return loginState{}, httpx.Public(errors.New("login state signature is invalid"))
	}
	b, err := base64.RawURLEncoding.DecodeString(payload)
	if err != nil {
		return loginState{}, err
	}
	var v loginState
	if err := json.Unmarshal(b, &v); err != nil {
		return loginState{}, err
	}
	if time.Now().Unix() > v.Expires {
		return loginState{}, httpx.Public(errors.New("the login took too long; try again"))
	}
	return v, nil
}

const loginTimeout = 10 * time.Minute

func (s *SSO) setState(w http.ResponseWriter, v loginState, crossSitePost bool) {
	v.Expires = time.Now().Add(loginTimeout).Unix()
	c := &http.Cookie{Name: stateCookie, Value: s.sign(v), Path: "/api/v1/auth/", HttpOnly: true, //nolint:gosec // G124: Secure on https public URLs.
		Secure: s.secure(), MaxAge: int(loginTimeout.Seconds()), SameSite: http.SameSiteLaxMode}
	if crossSitePost && s.secure() {
		// SAML responses arrive as a cross-site POST, which Lax cookies do not accompany.
		c.SameSite = http.SameSiteNoneMode
	}
	http.SetCookie(w, c)
}

func (s *SSO) takeState(w http.ResponseWriter, r *http.Request, provider string) (loginState, error) {
	c, err := r.Cookie(stateCookie)
	if err != nil {
		return loginState{}, httpx.Public(errors.New("login state cookie missing; start the login again from Stashyard"))
	}
	http.SetCookie(w, &http.Cookie{Name: stateCookie, Value: "", Path: "/api/v1/auth/", MaxAge: -1, HttpOnly: true, Secure: s.secure()}) //nolint:gosec // G124: deletes the cookie.
	v, err := s.verify(c.Value)
	if err != nil {
		return loginState{}, err
	}
	if v.Provider != provider {
		return loginState{}, httpx.Public(errors.New("login state belongs to another provider"))
	}
	return v, nil
}

// returnTo accepts only local paths, so a login link cannot redirect users to another site.
func returnTo(r *http.Request) string {
	p := r.URL.Query().Get("returnTo")
	// Browsers drop tabs and newlines and read backslashes as slashes, so "/\t/host" or "/\\host" would leave the
	// site: refuse control characters and backslashes outright, then require a plain absolute path.
	if p == "" || strings.ContainsFunc(p, func(c rune) bool { return c < 0x20 || c == 0x7f || c == '\\' }) {
		return "/"
	}
	u, err := url.Parse(p)
	if err != nil || u.Scheme != "" || u.Host != "" || u.User != nil || !strings.HasPrefix(u.Path, "/") ||
		strings.HasPrefix(u.Path, "//") || strings.HasPrefix(u.EscapedPath(), "//") {
		return "/"
	}
	return u.RequestURI()
}

// finish creates or refreshes the user and starts a session, or reports the failure. after, if not nil, runs once
// the user is known and enabled, before the session starts.
func (s *SSO) finish(w http.ResponseWriter, r *http.Request, method string, id iam.ExternalIdentity, dest string,
	after func(context.Context, *iam.User) error) {
	u, err := s.opts.Store.UpsertExternalUser(r.Context(), id)
	if err == nil && u.Disabled {
		err = httpx.Public(errors.New("account disabled"))
	}
	if err == nil && after != nil {
		err = after(r.Context(), u)
	}
	if err == nil {
		err = s.opts.StartSession(w, r, u, method)
	}
	if err != nil {
		s.fail(w, r, method, id.Username, err)
		return
	}
	s.opts.Audit(r, u.Username, "login", u.Username, true, map[string]any{"method": method})
	http.Redirect(w, r, dest, http.StatusFound) //nolint:gosec // G710: dest is a local path checked by returnTo.
}

func (s *SSO) fail(w http.ResponseWriter, r *http.Request, method, user string, err error) {
	id := httpx.RequestID(w)
	s.opts.Logger.Warn("sso login failed", "method", method, "user", user, "request_id", id, "err", err)
	if user == "" {
		user = "anonymous"
	}
	s.opts.Audit(r, user, "login", user, false, map[string]any{"method": method, "error": err.Error()})
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusUnauthorized)
	// Only a message written for the client is shown: the error may hold the identity provider's answers and
	// addresses, or a database error, and the caller is not signed in.
	msg := "sign-in failed (request ID " + id + ")"
	if m, ok := httpx.PublicMessage(err); ok {
		msg = "sign-in failed: " + m
	}
	_ = json.NewEncoder(w).Encode(map[string]string{"error": msg})
}

func randomString() string {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	return base64.RawURLEncoding.EncodeToString(b)
}

// usernameFrom turns an identity provider's user name into a valid Stashyard username.
func usernameFrom(candidates ...string) string {
	for _, c := range candidates {
		c = strings.ToLower(strings.TrimSpace(c))
		if c != "" {
			return c
		}
	}
	return ""
}

// claimStrings reads a claim that is a string or a list of strings.
func claimStrings(v any) []string {
	switch t := v.(type) {
	case string:
		return []string{t}
	case []any:
		out := make([]string, 0, len(t))
		for _, e := range t {
			if s, ok := e.(string); ok {
				out = append(out, s)
			}
		}
		return out
	case []string:
		return t
	}
	return nil
}
