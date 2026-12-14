// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// SCIM provisioning administration (docs/how-to/scim.md): the tokens identity providers use at /scim/v2, and the
// explicit links of existing groups to a provider's SCIM groups. Admins only.
func (a *api) registerSCIM(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/scim/tokens", a.listSCIMTokens)
	mux.HandleFunc("POST /api/v1/scim/tokens", a.createSCIMToken)
	mux.HandleFunc("POST /api/v1/scim/tokens/{id}/rotate", a.rotateSCIMToken)
	mux.HandleFunc("DELETE /api/v1/scim/tokens/{id}", a.deleteSCIMToken)
	mux.HandleFunc("PUT /api/v1/groups/{name}/scim", a.linkGroupSCIM)
	mux.HandleFunc("DELETE /api/v1/groups/{name}/scim", a.unlinkGroupSCIM)
}

// CreatedSCIMToken is a new SCIM token with its secret, which is shown only once.
type CreatedSCIMToken struct {
	*iam.SCIMToken
	Secret string `json:"secret"`
}

type scimTokenList struct {
	Tokens []*iam.SCIMToken `json:"tokens"`
}

func (a *api) listSCIMTokens(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	ts, err := a.IAM.ListSCIMTokens(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, scimTokenList{Tokens: ts})
}

type newSCIMToken struct {
	Provider string `json:"provider"`
	Name     string `json:"name"`
}

// scimProvider refuses providers that are not configured OIDC or SAML providers.
func (a *api) scimProvider(name string) error {
	if a.SSO == nil {
		return fmt.Errorf("%w: no OIDC or SAML provider is configured", iam.ErrInvalid)
	}
	if _, ok := a.SSO.SCIMSource(name); !ok {
		return fmt.Errorf("%w: %q is not an OIDC or SAML provider of this server (auth.oidc, auth.saml)", iam.ErrInvalid, name)
	}
	return nil
}

func (a *api) createSCIMToken(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in newSCIMToken
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if in.Name == "" {
		in.Name = in.Provider
	}
	if err := a.scimProvider(in.Provider); err != nil {
		a.fail(w, err)
		return
	}
	secret, t, err := a.IAM.CreateSCIMToken(r.Context(), in.Provider, in.Name, a.Auth.Actor(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "scim.token.create", t.Provider, map[string]any{"id": t.ID, "name": t.Name})
	httpx.JSON(w, http.StatusCreated, CreatedSCIMToken{SCIMToken: t, Secret: secret})
}

func scimTokenID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil {
		return 0, fmt.Errorf("SCIM token %w", iam.ErrNotFound)
	}
	return id, nil
}

// rotateSCIMToken makes a new token for the same provider; the old one works until it is deleted, so the identity
// provider can switch without a gap.
func (a *api) rotateSCIMToken(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, err := scimTokenID(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	secret, t, err := a.IAM.RotateSCIMToken(r.Context(), id, a.Auth.Actor(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "scim.token.rotate", t.Provider, map[string]any{"id": t.ID, "previous": id, "name": t.Name})
	httpx.JSON(w, http.StatusCreated, CreatedSCIMToken{SCIMToken: t, Secret: secret})
}

func (a *api) deleteSCIMToken(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	id, err := scimTokenID(r)
	if err == nil {
		var t *iam.SCIMToken
		if t, err = a.IAM.GetSCIMToken(r.Context(), id); err == nil {
			if err = a.IAM.DeleteSCIMToken(r.Context(), id); err == nil {
				a.audit(r, "scim.token.delete", t.Provider, map[string]any{"id": id, "name": t.Name})
			}
		}
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

// linkGroupSCIM maps an existing group to a provider's SCIM group, by the SCIM group's displayName.
func (a *api) linkGroupSCIM(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.GroupSCIM
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if err := a.scimProvider(in.Provider); err != nil {
		a.fail(w, err)
		return
	}
	g, err := a.IAM.LinkGroupSCIM(r.Context(), r.PathValue("name"), iam.GroupSCIM{Provider: in.Provider, DisplayName: in.DisplayName})
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.scim-link", g.Name, map[string]any{"provider": in.Provider, "displayName": in.DisplayName})
	httpx.JSON(w, http.StatusOK, g)
}

func (a *api) unlinkGroupSCIM(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	g, err := a.IAM.UnlinkGroupSCIM(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.scim-unlink", g.Name, nil)
	httpx.JSON(w, http.StatusOK, g)
}
