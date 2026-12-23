// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"fmt"
	"mime"
	"net/http"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
	"github.com/infinitedepo/stashyard/internal/sso"
)

func (a *api) registerAuth(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/auth/providers", a.providers)
	mux.HandleFunc("POST /api/v1/auth/login", a.login)
	mux.HandleFunc("POST /api/v1/auth/logout", a.logout)
	mux.HandleFunc("GET /api/v1/auth/me", a.me)
	mux.HandleFunc("POST /api/v1/auth/password", a.changePassword)
	mux.HandleFunc("POST /api/v1/auth/ci/token", a.ciToken)
	if a.SSO != nil {
		a.SSO.Register(mux)
	}
}

type providersResponse struct {
	// Local reports whether username and password sign-in is available.
	Local bool `json:"local"`
	// LDAP reports whether directory (LDAP or Active Directory) accounts can sign in with that form too.
	LDAP      bool           `json:"ldap"`
	Providers []sso.Provider `json:"providers"`
}

func (a *api) providers(w http.ResponseWriter, _ *http.Request) {
	out := providersResponse{Local: true, LDAP: a.Auth.HasDirectory(), Providers: []sso.Provider{}}
	if a.SSO != nil {
		out.Providers = a.SSO.Providers()
	}
	httpx.JSON(w, http.StatusOK, out)
}

type loginRequest struct {
	Username string `json:"username"`
	Password string `json:"password"`
}

// notCrossSiteForm refuses requests a cross-site HTML form can send (text/plain, urlencoded or multipart bodies
// without custom headers), so another site cannot sign a browser in or out (login CSRF). Browsers send neither a
// JSON content type nor a custom header cross-site without a CORS preflight, which Stashyard never grants.
func notCrossSiteForm(r *http.Request) error {
	if r.Header.Get(auth.CSRFHeader) != "" {
		return nil
	}
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err == nil && mt == "application/json" {
		return nil
	}
	return fmt.Errorf("%w: send Content-Type: application/json or the %s header", auth.ErrForbidden, auth.CSRFHeader)
}

func (a *api) login(w http.ResponseWriter, r *http.Request) {
	if err := notCrossSiteForm(r); err != nil {
		a.fail(w, err)
		return
	}
	var in loginRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	u, method, err := a.Auth.CheckPassword(r.Context(), a.Auth.ClientIP(r), in.Username, in.Password)
	if err == nil && u.Disabled {
		err = fmt.Errorf("%w: account disabled", auth.ErrUnauthenticated)
	}
	if err == nil {
		err = a.Auth.StartSession(w, r, u, method)
	}
	if err != nil {
		if method == "" {
			method = auth.MethodPassword
		}
		name := audit.Trim(in.Username)
		details := map[string]any{"method": method}
		if errors.Is(err, iam.ErrLocked) {
			details["error"] = err.Error()
			if a.Log != nil {
				a.Log.Info("sign-in refused: account locked", "user", name, "ip", a.Auth.ClientIP(r))
			}
		}
		a.Audit.Record(r.Context(), auditEntry(a, r, name, "login", name, false, details))
		if errors.Is(err, iam.ErrBadPassword) || errors.Is(err, iam.ErrLocked) {
			// The same answer for a locked account as for a wrong password; the audit log has which.
			err = fmt.Errorf("%w: %w", auth.ErrUnauthenticated, iam.ErrBadPassword)
		}
		a.fail(w, err)
		return
	}
	a.Audit.Record(r.Context(), auditEntry(a, r, u.Username, "login", u.Username, true, map[string]any{"method": method}))
	httpx.JSON(w, http.StatusOK, u)
}

func (a *api) logout(w http.ResponseWriter, r *http.Request) {
	if err := notCrossSiteForm(r); err != nil {
		a.fail(w, err)
		return
	}
	if c, err := r.Cookie(auth.SessionCookie); err == nil && c.Value != "" {
		if p, err := a.Auth.Principal(r); err == nil && p.Method == auth.MethodSession {
			a.audit(r, "logout", p.Name(), nil)
		}
		if err := a.IAM.DeleteSession(r.Context(), c.Value); err != nil {
			a.fail(w, err)
			return
		}
	}
	a.Auth.ClearSessionCookie(w, r)
	w.WriteHeader(http.StatusNoContent)
}

type meResponse struct {
	*iam.User
	// Method is how this request authenticated: token, session, password or bootstrap.
	Method string `json:"method"`
	// Token is the API key used, if any.
	Token *iam.Token `json:"token,omitempty"`
	// ExpiringTokens are the user's API keys that expire within ReminderDays, for the portal's reminder banner.
	ExpiringTokens []*iam.Token `json:"expiringTokens"`
	// ServiceAccounts are the service accounts whose API keys the caller manages: those owned by one of their
	// groups, or every one for an admin.
	ServiceAccounts []string `json:"serviceAccounts"`
}

func (a *api) me(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var groups []string
	if p.User != nil {
		groups = p.User.Groups
	}
	accounts, err := a.IAM.ServiceAccountsOwnedBy(r.Context(), groups, p.IsAdmin())
	if err != nil {
		a.fail(w, err)
		return
	}
	if p.User == nil {
		httpx.JSON(w, http.StatusOK, meResponse{User: &iam.User{Username: p.Name(), Admin: true, Groups: []string{}}, Method: p.Method,
			ExpiringTokens: []*iam.Token{}, ServiceAccounts: accounts})
		return
	}
	expiring, err := a.IAM.ListTokens(r.Context(), iam.TokenFilter{UserID: p.User.ID, Origin: iam.OriginAPI,
		ExpiringWithin: time.Duration(iam.ReminderDays[0]) * 24 * time.Hour})
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, meResponse{User: p.User, Method: p.Method, Token: p.Token, ExpiringTokens: expiring,
		ServiceAccounts: accounts})
}

type passwordChange struct {
	Current string `json:"current"`
	New     string `json:"new"`
	// RevokeKeys revokes the user's API keys with the change; true when left out.
	RevokeKeys *bool `json:"revokeKeys,omitempty"`
}

// changePassword lets a local user change their own password; it requires the current one and a session or the
// password itself, never just an API key.
func (a *api) changePassword(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	if p.User == nil || p.Token != nil {
		a.fail(w, fmt.Errorf("%w: sign in with your password to change it", auth.ErrForbidden))
		return
	}
	var in passwordChange
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	// Through the sign-in limits, like any other password check.
	if _, _, err := a.Auth.CheckPassword(r.Context(), a.Auth.ClientIP(r), p.User.Username, in.Current); err != nil {
		if _, limited := errors.AsType[*ratelimit.Error](err); limited {
			a.fail(w, err)
			return
		}
		a.fail(w, fmt.Errorf("%w: current password is wrong", auth.ErrForbidden))
		return
	}
	revoked, err := a.IAM.SetPassword(r.Context(), p.User.Username, in.New, in.RevokeKeys == nil || *in.RevokeKeys)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "user.password", p.User.Username, map[string]any{"keysRevoked": revoked})
	w.WriteHeader(http.StatusNoContent)
}

type ciTokenRequest struct {
	// Token is the CI system's OIDC token (for GitHub Actions, from ACTIONS_ID_TOKEN_REQUEST_URL).
	Token string `json:"token"`
}

type ciTokenResponse struct {
	Token     string    `json:"token"`
	ExpiresAt time.Time `json:"expiresAt"`
	Username  string    `json:"username"`
}

func (a *api) ciToken(w http.ResponseWriter, r *http.Request) {
	var in ciTokenRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	// Hardening: invalid tokens (sso.ErrInvalidToken) count against the client's budget of failed token checks, and
	// past it the exchange is refused before any work. The password budget plays no part.
	if err := a.Auth.TokenFailureLimited(r); err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.CI.Exchange(r.Context(), in.Token)
	if err != nil {
		a.Audit.Record(r.Context(), auditEntry(a, r, "anonymous", "token.ci-exchange", "", false, map[string]any{"error": err.Error()}))
		if errors.Is(err, sso.ErrInvalidToken) {
			a.Auth.ChargeTokenFailure(r)
		}
		if errors.Is(err, sso.ErrUntrusted) {
			err = fmt.Errorf("%w: %w", auth.ErrUnauthenticated, err)
		}
		a.fail(w, err)
		return
	}
	a.Audit.Record(r.Context(), auditEntry(a, r, res.Token.Owner, "token.ci-exchange", res.Token.Owner, true,
		map[string]any{"rule": res.Rule.Name, "subject": res.Subject, "token": res.Token.ID}))
	httpx.JSON(w, http.StatusCreated, ciTokenResponse{Token: res.Secret, ExpiresAt: *res.Token.ExpiresAt, Username: res.Token.Owner})
}
