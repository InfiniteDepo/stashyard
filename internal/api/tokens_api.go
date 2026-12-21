// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"fmt"
	"net/http"
	"slices"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

func (a *api) registerTokens(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/tokens", a.listMyTokens)
	mux.HandleFunc("POST /api/v1/tokens", a.createToken)
	mux.HandleFunc("POST /api/v1/tokens/{id}/rotate", a.rotateToken)
	mux.HandleFunc("DELETE /api/v1/tokens/{id}", a.revokeToken)
	mux.HandleFunc("GET /api/v1/admin/tokens", a.listAllTokens)
}

type tokenList struct {
	Tokens []*iam.Token `json:"tokens"`
}

// CreatedToken is a new or rotated key with its secret, which is shown only once.
type CreatedToken struct {
	*iam.Token
	Secret string `json:"secret"`
}

// keyOwner resolves whose keys the caller manages: their own, or a service account's if serviceAccount is set and
// the caller belongs to its owner group (or is an admin).
func (a *api) keyOwner(ctx context.Context, p *auth.Principal, serviceAccount string) (*iam.User, error) {
	if serviceAccount == "" {
		if p.User == nil {
			return nil, fmt.Errorf("%w: the bootstrap token has no keys of its own; create a user", iam.ErrInvalid)
		}
		return p.User, nil
	}
	sa, err := a.IAM.GetUser(ctx, serviceAccount)
	if err != nil {
		return nil, err
	}
	if sa.Kind != iam.KindService {
		return nil, fmt.Errorf("%w: %s is not a service account", iam.ErrInvalid, sa.Username)
	}
	if p.IsAdmin() {
		return sa, nil
	}
	if p.User != nil && slices.Contains(p.User.Groups, sa.OwnerGroup) {
		return sa, nil
	}
	return nil, fmt.Errorf("%w: only members of %s manage the keys of %s", auth.ErrForbidden, sa.OwnerGroup, sa.Username)
}

// mayManage reports whether the caller may rotate or revoke key t.
func (a *api) mayManage(ctx context.Context, p *auth.Principal, t *iam.Token) error {
	if p.IsAdmin() || (p.User != nil && p.User.ID == t.UserID()) {
		return nil
	}
	owner, err := a.IAM.GetUserByID(ctx, t.UserID())
	if err != nil {
		return err
	}
	if owner.Kind == iam.KindService {
		if _, err := a.keyOwner(ctx, p, owner.Username); err == nil {
			return nil
		}
	}
	// Do not reveal that someone else's key exists.
	return fmt.Errorf("token %w", iam.ErrNotFound)
}

func (a *api) listMyTokens(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	owner, err := a.keyOwner(r.Context(), p, r.URL.Query().Get("serviceAccount"))
	if err != nil {
		a.fail(w, err)
		return
	}
	ts, err := a.IAM.ListTokens(r.Context(), iam.TokenFilter{UserID: owner.ID})
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, tokenList{Tokens: ts})
}

type createTokenRequest struct {
	iam.NewToken
	// ServiceAccount creates the key for a service account instead of the caller.
	ServiceAccount string `json:"serviceAccount"`
}

func (a *api) createToken(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	var in createTokenRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if parent := p.Token; parent != nil {
		// A key can only create keys that are no more powerful and live no longer than itself.
		if parent.Origin != "api" {
			a.fail(w, fmt.Errorf("%w: keys from a CI exchange cannot create keys", auth.ErrForbidden))
			return
		}
		if len(parent.Repositories) > 0 {
			if len(in.Repositories) == 0 {
				in.Repositories = parent.Repositories
			}
			for _, rp := range in.Repositories {
				if !slices.Contains(parent.Repositories, rp) {
					a.fail(w, fmt.Errorf("%w: the key used is limited to %v", auth.ErrForbidden, parent.Repositories))
					return
				}
			}
		}
		if in.ServiceAccount != "" && (parent.ReadOnly || len(parent.Repositories) > 0) {
			a.fail(w, fmt.Errorf("%w: a scoped or read-only key cannot create service account keys; sign in or use "+
				"an unrestricted key", auth.ErrForbidden))
			return
		}
		in.ReadOnly = in.ReadOnly || parent.ReadOnly
		in.NotAfter = parent.ExpiresAt
	}
	owner, err := a.keyOwner(r.Context(), p, in.ServiceAccount)
	if err != nil {
		a.fail(w, err)
		return
	}
	if owner.Disabled {
		a.fail(w, fmt.Errorf("%w: %s is disabled", iam.ErrInvalid, owner.Username))
		return
	}
	secret, t, err := a.IAM.CreateToken(r.Context(), owner.ID, in.NewToken, a.Tokens(), "api")
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "token.create", owner.Username, map[string]any{"token": t.ID, "name": t.Name,
		"repositories": t.Repositories, "readOnly": t.ReadOnly, "expiresAt": t.ExpiresAt})
	httpx.JSON(w, http.StatusCreated, CreatedToken{Token: t, Secret: secret})
}

func (a *api) tokenFromPath(w http.ResponseWriter, r *http.Request) (*auth.Principal, *iam.Token, bool) {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return nil, nil, false
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		a.fail(w, fmt.Errorf("token %w", iam.ErrNotFound))
		return nil, nil, false
	}
	t, err := a.IAM.GetToken(r.Context(), id)
	if err == nil {
		err = a.mayManage(r.Context(), p, t)
	}
	if err != nil {
		a.fail(w, err)
		return nil, nil, false
	}
	return p, t, true
}

// mayManageOtherKeys reports whether a request authenticated with key k may rotate or revoke other keys. Only an
// unrestricted, self-service key may: otherwise a scoped, read-only or CI key could swap itself for a broader one.
func mayManageOtherKeys(k *iam.Token) bool {
	return k.Origin == iam.OriginAPI && !k.ReadOnly && len(k.Repositories) == 0
}

func (a *api) rotateToken(w http.ResponseWriter, r *http.Request) {
	p, t, ok := a.tokenFromPath(w, r)
	if !ok {
		return
	}
	if p.Token != nil && p.Token.ReadOnly {
		a.fail(w, fmt.Errorf("%w: a read-only key cannot rotate keys", auth.ErrForbidden))
		return
	}
	if p.Token != nil && p.Token.ID != t.ID && !mayManageOtherKeys(p.Token) {
		a.fail(w, fmt.Errorf("%w: a scoped or CI key can rotate only itself; sign in or use an unrestricted key", auth.ErrForbidden))
		return
	}
	// Rotation replaces the secret; with a key, it does not extend a key's life: a key rotating itself keeps its
	// expiry, and a key rotating another gives it no later expiry than its own. A session renews it in full.
	var o iam.RotateOptions
	if p.Token != nil {
		o.KeepExpiry = p.Token.ID == t.ID
		o.NotAfter = p.Token.ExpiresAt
	}
	secret, nt, err := a.IAM.RotateTokenWith(r.Context(), t.ID, a.Tokens(), o)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "token.rotate", nt.Owner, map[string]any{"token": nt.ID, "name": nt.Name, "expiresAt": nt.ExpiresAt})
	httpx.JSON(w, http.StatusOK, CreatedToken{Token: nt, Secret: secret})
}

func (a *api) revokeToken(w http.ResponseWriter, r *http.Request) {
	p, t, ok := a.tokenFromPath(w, r)
	if !ok {
		return
	}
	if p.Token != nil && p.Token.ID != t.ID && !mayManageOtherKeys(p.Token) {
		a.fail(w, fmt.Errorf("%w: a scoped, read-only or CI key can revoke only itself; sign in or use an unrestricted key", auth.ErrForbidden))
		return
	}
	if err := a.IAM.RevokeToken(r.Context(), t.ID); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "token.revoke", t.Owner, map[string]any{"token": t.ID, "name": t.Name})
	w.WriteHeader(http.StatusNoContent)
}

// listAllTokens lets admins list and filter every key in the system, with last use time and address.
func (a *api) listAllTokens(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	q := r.URL.Query()
	f := iam.TokenFilter{Owner: q.Get("owner"), Origin: q.Get("origin"), Query: q.Get("q")}
	if s := q.Get("expiringWithin"); s != "" {
		d, err := iam.ParseDuration(s)
		if err != nil {
			a.fail(w, fmt.Errorf("%w: expiringWithin: %w", httpx.ErrBadRequest, err))
			return
		}
		f.ExpiringWithin = d
	}
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-1000", httpx.ErrBadRequest))
			return
		}
		f.Limit = n
	}
	ts, err := a.IAM.ListTokens(r.Context(), f)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, tokenList{Tokens: ts})
}
