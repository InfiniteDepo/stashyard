// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// ErrorBody is Artifactory's error shape, the body of every error under the prefix.
type ErrorBody struct {
	Errors []ErrorItem `json:"errors"`
}

// ErrorItem is one error of an ErrorBody.
type ErrorItem struct {
	Status  int    `json:"status"`
	Message string `json:"message"`
}

// errNotFound answers a path that names nothing served here.
var errNotFound = fmt.Errorf("%w: no such resource", httpx.ErrNotFound)

// fail writes err in Artifactory's shape, with the status of httpx.Status and the message of httpx.Message, so it
// says no more than the same error anywhere else (a 503 keeps its Retry-After).
func (h *Handler) fail(w http.ResponseWriter, err error) {
	status := httpx.Status(err)
	msg := httpx.Message(w, h.opts.Log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	writeError(w, status, msg)
}

func writeError(w http.ResponseWriter, status int, msg string) {
	secure(w.Header())
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(ErrorBody{Errors: []ErrorItem{{Status: status, Message: msg}}})
}

// contentSecurityPolicy is the Content-Security-Policy of every answer under the prefix: nothing it serves is a
// page, so a browser that opens one runs and loads nothing.
const contentSecurityPolicy = "sandbox; default-src 'none'"

// secure sets the security headers every answer under the prefix carries.
func secure(h http.Header) {
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Content-Security-Policy", contentSecurityPolicy)
}

// Credential headers.
const (
	// artAPIHeader carries an Artifactory API key; here, a Stashyard API key.
	artAPIHeader = "X-JFrog-Art-Api"
)

// errJFrogCredential refuses the credentials of a JFrog server, which cannot be verified here.
var errJFrogCredential = httpx.Public(fmt.Errorf("%w: JFrog API keys and access tokens are not accepted; "+
	"create a Stashyard API key (sy_...) and use it as the access token or password", auth.ErrUnauthenticated))

// adapt maps the credentials Artifactory clients send onto Stashyard's (ADR 0020, "Authentication mapping"):
//
//   - X-JFrog-Art-Api: a Stashyard API key, sent on as a bearer token. Passwords and other secrets are refused in
//     it. It is ignored when Authorization is present, as Artifactory does.
//   - Authorization (bearer, bare, or basic with a key or a password as the password): unchanged.
//   - A JFrog API key (AKCp...) or access token (a JWT), wherever it is sent: refused with a hint.
//   - Cookies: dropped, so the portal's session never authenticates here and cross-site requests carry nothing.
func adapt(r *http.Request) (*http.Request, error) {
	r = r.Clone(r.Context())
	r.Header.Del("Cookie")
	if key := r.Header.Get(artAPIHeader); key != "" {
		r.Header.Del(artAPIHeader)
		if r.Header.Get("Authorization") == "" {
			if jfrogCredential(key) {
				return nil, errJFrogCredential
			}
			if !strings.HasPrefix(key, iam.TokenPrefix) {
				return nil, httpx.Public(fmt.Errorf("%w: %s takes a Stashyard API key (sy_...) only",
					auth.ErrUnauthenticated, artAPIHeader))
			}
			r.Header.Set("Authorization", "Bearer "+key)
		}
	}
	if secret := presented(r); secret != "" && jfrogCredential(secret) {
		return nil, errJFrogCredential
	}
	return r, nil
}

// presented returns the secret in r's Authorization header: a bearer token, a bare value, or a basic password.
func presented(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	if _, pw, ok := r.BasicAuth(); ok {
		return pw
	}
	if !strings.ContainsAny(h, " \t") {
		return h
	}
	return ""
}

// jfrogCredential reports whether s is a JFrog API key (AKCp...) or a JFrog access token (a JWT: three base64url
// parts, the first a JSON header).
func jfrogCredential(s string) bool {
	return strings.HasPrefix(s, "AKCp") || (strings.HasPrefix(s, "eyJ") && strings.Count(s, ".") == 2)
}
