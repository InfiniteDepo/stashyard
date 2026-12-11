// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// Docker clients only pull anonymously from registries that answer with a Bearer challenge: a Basic challenge makes
// them ask for credentials. So the registry runs a minimal token service. A token wraps the credentials the client
// presented to it (none, for anonymous pulls), sealed with the server's secrets key, and every request carrying it
// is authenticated as if it had sent those credentials, so permissions are checked as usual. Without a secrets key
// the registry falls back to Basic challenges.

const (
	tokenPrefix = "sydk."
	tokenTTL    = time.Hour
	tokenPath   = "token"
)

type tokenClaims struct {
	Header  string `json:"h,omitempty"`
	Expires int64  `json:"e"`
}

// bearerEnabled reports whether the registry issues tokens.
func (h *handler) bearerEnabled() bool {
	b := h.svc.Repos.Box()
	return b != nil && b.Enabled()
}

// challenge is the WWW-Authenticate value of a 401.
func (h *handler) challenge(r *http.Request) string {
	if !h.bearerEnabled() {
		return `Basic realm="stashyard"`
	}
	return fmt.Sprintf(`Bearer realm="%s/v2/%s",service="stashyard"`, h.realmBase(r), tokenPath)
}

// realmBase is the base URL of the token service as the client reached the registry: the public URL when the
// request came to it, otherwise the address the request came to, which the client can reach too.
func (h *handler) realmBase(r *http.Request) string {
	base := h.svc.BaseURL(r)
	if u, err := url.Parse(base); err == nil && u.Host == r.Host {
		return base
	}
	direct := *h.svc
	direct.PublicURL = ""
	return direct.BaseURL(r)
}

// fail writes err as a registry error, with the challenge if it is a 401.
func (h *handler) fail(w http.ResponseWriter, r *http.Request, err error) {
	writeError(w, h.svc, err, h.challenge(r))
}

// issueToken answers GET /v2/token: a token for the credentials sent, which must be valid if sent at all.
func (h *handler) issueToken(w http.ResponseWriter, r *http.Request) {
	if !h.bearerEnabled() {
		h.fail(w, r, errCode{http.StatusNotFound, "NOT_FOUND", "this registry does not issue tokens; use Basic authentication"})
		return
	}
	header := r.Header.Get("Authorization")
	if header != "" && h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, r, fmt.Errorf("%w: invalid credentials", auth.ErrUnauthenticated))
		return
	}
	now := time.Now()
	raw, err := json.Marshal(tokenClaims{Header: header, Expires: now.Add(tokenTTL).Unix()})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	sealed, err := h.svc.Repos.Box().Seal(string(raw))
	if err != nil {
		h.fail(w, r, err)
		return
	}
	token := tokenPrefix + sealed
	w.Header().Set("Cache-Control", "no-store")
	httpx.JSON(w, http.StatusOK, map[string]any{"token": token, "access_token": token,
		"expires_in": int(tokenTTL.Seconds()), "issued_at": now.UTC().Format(time.RFC3339)})
}

// useToken replaces a registry token in r with the credentials it wraps. It returns false for a token that is
// invalid or expired.
func (h *handler) useToken(r *http.Request) bool {
	sealed, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Bearer "+tokenPrefix)
	if !ok {
		return true
	}
	if !h.bearerEnabled() {
		return false
	}
	raw, err := h.svc.Repos.Box().Open(strings.TrimSpace(sealed))
	if err != nil {
		return false
	}
	var c tokenClaims
	if json.Unmarshal([]byte(raw), &c) != nil || time.Now().Unix() >= c.Expires {
		return false
	}
	if c.Header == "" {
		r.Header.Del("Authorization")
	} else {
		r.Header.Set("Authorization", c.Header)
	}
	return true
}
