// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// Tokens: POST api/security/token (ADR 0020, "Later"). jf c add with a user and a password has the CLI ask for a
// token there on its next run, and then authenticate with that token rather than the password. Here the token is a
// Stashyard API key (sy_...), created through the native POST /api/v1/tokens, so every rule of keys applies as it
// does there: it belongs to the caller, it is limited and read-only as the key used is (a key never creates a wider
// one), it expires no later than that key and within the owner's maximum lifetime, a CI key cannot create one, and
// the creation is audited (token.create, marked "api": "artifactory"). On top of those, a key created here always
// expires, within the lifetime asked for (an hour by default, as Artifactory's).
//
// Keys cannot be refreshed: refreshable=true (which the JFrog CLI always sends) is accepted and changes nothing, and
// the answer has no refresh_token, so the CLI keeps the key it was given until it expires (docs/artifactory.md,
// "Connect the JFrog CLI"). The answer's scope is always member-of-groups:*, what every key created here carries,
// whichever of the accepted scopes was asked for.

// tokenName is the name of the keys created here, as the portal and GET /api/v1/tokens list them.
const tokenName = "artifactory api/security/token"

// defaultTokenLife is the lifetime of a key when the request gives none (Artifactory's default for expires_in).
const defaultTokenLife = time.Hour

// maxTokenForm bounds the body of a token request.
const maxTokenForm = 8 << 10

// tokenScope is the scope of every key created here: its owner's permissions.
const tokenScope = "member-of-groups:*"

// tokenScopes are the scopes a request may ask for: each means the caller's own permissions, which is all a key
// created here carries.
var tokenScopes = []string{"member-of-groups:*", "applied-permissions/user", "api:*"}

// tokenFields are the form fields a token request may carry.
var tokenFields = []string{"username", "scope", "expires_in", "refreshable", "grant_type", "audience"}

func badToken(format string, args ...any) error {
	return httpx.Public(fmt.Errorf("%w: %s", httpx.ErrBadRequest, fmt.Sprintf(format, args...)))
}

// tokenRequest is a parsed token request.
type tokenRequest struct {
	username string
	life     time.Duration
}

// parseTokenForm reads a token request's form fields. Only what Stashyard can honour is accepted: a request for a
// refresh, another audience, a scope other than the caller's own permissions or a token that never expires answers
// 400, rather than a key that is not what was asked for.
func parseTokenForm(form url.Values) (*tokenRequest, error) {
	for k, v := range form {
		if !slices.Contains(tokenFields, k) {
			return nil, badToken("%s is not supported here; create keys with other settings with POST /api/v1/tokens", k)
		}
		if len(v) != 1 {
			return nil, badToken("%s is given more than once", k)
		}
	}
	switch form.Get("grant_type") {
	case "", "client_credentials":
	case "refresh_token":
		return nil, badToken("Stashyard keys cannot be refreshed: ask for a new token")
	default:
		return nil, badToken("grant_type must be client_credentials")
	}
	if form.Get("audience") != "" {
		return nil, badToken("audience is not supported: a token is valid on this server only")
	}
	// Accepted, as the CLI sends it, and ignored: no key is refreshable, and the answer has no refresh_token.
	if v := form.Get("refreshable"); v != "" {
		if _, err := strconv.ParseBool(v); err != nil {
			return nil, badToken("refreshable must be true or false")
		}
	}
	t := &tokenRequest{username: form.Get("username"), life: defaultTokenLife}
	for s := range strings.FieldsSeq(form.Get("scope")) {
		if !slices.Contains(tokenScopes, s) {
			return nil, badToken("scope %q is not supported: a token carries its owner's permissions (scope "+
				"member-of-groups:*); create a key limited to some repositories with POST /api/v1/tokens", s)
		}
	}
	if v := form.Get("expires_in"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		switch {
		case err != nil || n < 0:
			return nil, badToken("expires_in must be a number of seconds")
		case n == 0:
			return nil, badToken("tokens that never expire are not created here: give expires_in in seconds")
		case n > int64(100*365*24*time.Hour/time.Second):
			return nil, badToken("expires_in is too large")
		}
		t.life = time.Duration(n) * time.Second
	}
	return t, nil
}

// nativeToken is the body of the native POST /api/v1/tokens that a token request becomes.
type nativeToken struct {
	Name      string     `json:"name"`
	ExpiresAt *time.Time `json:"expiresAt,omitempty"`
	ExpiresIn string     `json:"expiresIn,omitempty"`
}

// tokenBody is the native request for t, made by principal p at now: a key used to ask expires no later than itself,
// so the new key gets that key's expiry if the lifetime asked for would outlive it.
func tokenBody(t *tokenRequest, p *auth.Principal, now time.Time) nativeToken {
	if p.Token != nil && p.Token.ExpiresAt != nil && p.Token.ExpiresAt.Before(now.Add(t.life)) {
		exp := p.Token.ExpiresAt.UTC()
		return nativeToken{Name: tokenName, ExpiresAt: &exp}
	}
	return nativeToken{Name: tokenName, ExpiresIn: t.life.String()}
}

// tokenResult is the answer to a token request, as Artifactory gives it.
type tokenResult struct {
	AccessToken string `json:"access_token"`
	ExpiresIn   int64  `json:"expires_in"`
	Scope       string `json:"scope"`
	TokenType   string `json:"token_type"`
}

// createToken serves POST api/security/token.
func (h *Handler) createToken(w http.ResponseWriter, r *http.Request, _ string) {
	p, err := h.opts.Auth.Principal(r)
	switch {
	case err != nil:
	case p.Anonymous():
		err = auth.ErrUnauthenticated // credentials, so a client sends them
	case h.opts.Tokens == nil:
		err = errNotFound
	case !isForm(r.Header.Get("Content-Type")):
		err = badToken("send the request as application/x-www-form-urlencoded")
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	r.Body = http.MaxBytesReader(w, r.Body, maxTokenForm)
	if err := r.ParseForm(); err != nil {
		h.fail(w, badToken("the form is invalid or larger than %d bytes", maxTokenForm))
		return
	}
	t, err := parseTokenForm(r.PostForm)
	if err == nil && t.username != "" && (p.User == nil || t.username != p.User.Username) {
		// Never a key of someone else, an admin's request included: use the native API, which audits whose it is.
		err = httpx.Public(fmt.Errorf("%w: a token can be created only for the user who asks (%s)", auth.ErrForbidden,
			p.Name()))
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	body, err := json.Marshal(tokenBody(t, p, time.Now()))
	if err != nil {
		h.fail(w, err)
		return
	}
	d := r.Clone(audit.WithAPI(r.Context(), API))
	d.Method, d.URL, d.RequestURI = http.MethodPost, &url.URL{Path: "/api/v1/tokens"}, ""
	d.Body, d.ContentLength = io.NopCloser(bytes.NewReader(body)), int64(len(body))
	d.Form, d.PostForm = nil, nil
	d.Header = d.Header.Clone()
	d.Header.Set("Content-Type", "application/json")
	rec := &recorder{header: http.Header{}}
	h.opts.Tokens.ServeHTTP(rec, d)
	var created struct {
		Secret    string     `json:"secret"`
		ExpiresAt *time.Time `json:"expiresAt"`
	}
	if status, msg, failed := rec.failure(); failed {
		writeError(w, status, msg)
		return
	}
	if err := json.Unmarshal(rec.body.Bytes(), &created); err != nil || created.Secret == "" || created.ExpiresAt == nil {
		h.fail(w, errors.Join(errors.New("artifactory: unexpected answer creating a key"), err))
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	//nolint:gosec // G117: the new key is the answer, to the caller who asked for it, once (as POST /api/v1/tokens).
	_ = json.NewEncoder(w).Encode(tokenResult{AccessToken: created.Secret, Scope: tokenScope, TokenType: "Bearer",
		ExpiresIn: max(0, int64(time.Until(*created.ExpiresAt).Round(time.Second)/time.Second))})
}

func isForm(contentType string) bool {
	ct, _, _ := strings.Cut(contentType, ";")
	return strings.EqualFold(strings.TrimSpace(ct), "application/x-www-form-urlencoded")
}

// errNoEncryption answers api/security/encryptedPassword with 409, which the JFrog CLI reads as "the server does not
// encrypt passwords" and then names --enc-password=false.
var errNoEncryption = httpx.Public(fmt.Errorf("%w: passwords are not encrypted here: configure the JFrog CLI with "+
	"--enc-password=false, or with an API key (--access-token)", httpx.ErrConflict))

// encryptedPassword serves GET api/security/encryptedPassword: always 409. Stashyard has no encrypted form of a
// password; a credential to keep in place of one is an API key.
func (h *Handler) encryptedPassword(w http.ResponseWriter, _ *http.Request, _ string) {
	h.fail(w, errNoEncryption)
}

// recorder keeps a native or format handler's answer, to be rewritten in Artifactory's shape: its status, and the
// start of its body (a key, a deploy's answer, or an error).
type recorder struct {
	header http.Header
	status int
	body   bytes.Buffer
}

func (c *recorder) Header() http.Header { return c.header }

func (c *recorder) WriteHeader(status int) {
	if c.status == 0 {
		c.status = status
	}
}

func (c *recorder) Write(b []byte) (int, error) {
	c.WriteHeader(http.StatusOK)
	c.body.Write(b[:min(len(b), max(0, maxErrorBody-c.body.Len()))])
	return len(b), nil
}

// failure returns the status and message of an error answer, and whether the answer was one.
func (c *recorder) failure() (int, string, bool) {
	if c.status < 400 {
		return 0, "", false
	}
	var e httpx.ErrorBody
	msg := http.StatusText(c.status)
	if json.Unmarshal(c.body.Bytes(), &e) == nil && e.Error != "" {
		msg = e.Error
	}
	return c.status, msg, true
}
