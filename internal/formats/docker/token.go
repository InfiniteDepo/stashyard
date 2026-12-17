// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
)

// Docker clients only pull anonymously from registries that answer with a Bearer challenge: a Basic challenge makes
// them ask for credentials. So the registry runs a minimal token service. A token wraps the credentials the client
// presented to it (none, for anonymous pulls), sealed with the server's secrets key, and every request carrying it
// is authenticated as if it had sent those credentials, so permissions are checked as usual. Tokens are encrypted
// with a key derived from the secrets key for this purpose alone. Without a secrets key the registry falls back to
// Basic challenges.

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
	return fmt.Sprintf(`Bearer realm="%s",service="stashyard"`, h.realm(r))
}

// realm is the token service's URL: on the public URL when one is set (with its path prefix, if any), never the
// request's address, which a reverse proxy may have rewritten to an internal one or to plain http.
func (h *handler) realm(r *http.Request) string {
	return h.svc.BaseURL(r) + "/v2/" + tokenPath
}

// tokenAEAD returns the cipher tokens are sealed with.
func (h *handler) tokenAEAD() (cipher.AEAD, error) {
	block, err := aes.NewCipher(h.svc.Repos.Box().DeriveKey("docker-token"))
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(block)
}

func (h *handler) sealToken(plain []byte) (string, error) {
	aead, err := h.tokenAEAD()
	if err != nil {
		return "", err
	}
	nonce := make([]byte, aead.NonceSize())
	if _, err := rand.Read(nonce); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(aead.Seal(nonce, nonce, plain, []byte(tokenPrefix))), nil
}

func (h *handler) openToken(sealed string) ([]byte, error) {
	aead, err := h.tokenAEAD()
	if err != nil {
		return nil, err
	}
	raw, err := base64.RawURLEncoding.DecodeString(sealed)
	if err != nil || len(raw) < aead.NonceSize() {
		return nil, errors.New("malformed token")
	}
	return aead.Open(nil, raw[:aead.NonceSize()], raw[aead.NonceSize():], []byte(tokenPrefix))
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
		// A sign-in refused for now (too many failures, or too many at once) says so, with Retry-After, rather
		// than calling the credentials invalid.
		if pr, ok := h.svc.Auth.(interface {
			Principal(*http.Request) (*auth.Principal, error)
		}); ok {
			if _, err := pr.Principal(r); err != nil {
				if _, limited := errors.AsType[*ratelimit.Error](err); limited {
					h.fail(w, r, err)
					return
				}
			}
		}
		h.fail(w, r, fmt.Errorf("%w: invalid credentials", auth.ErrUnauthenticated))
		return
	}
	now := time.Now()
	raw, err := json.Marshal(tokenClaims{Header: header, Expires: now.Add(tokenTTL).Unix()})
	if err != nil {
		h.fail(w, r, err)
		return
	}
	sealed, err := h.sealToken(raw)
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
	raw, err := h.openToken(strings.TrimSpace(sealed))
	if err != nil {
		return false
	}
	var c tokenClaims
	if json.Unmarshal(raw, &c) != nil || time.Now().Unix() >= c.Expires {
		return false
	}
	if c.Header == "" {
		r.Header.Del("Authorization")
	} else {
		r.Header.Set("Authorization", c.Header)
	}
	return true
}
