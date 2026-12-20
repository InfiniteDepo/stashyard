// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

func (a *api) registerIdentity(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/users", a.listUsers)
	mux.HandleFunc("POST /api/v1/users", a.createUser)
	mux.HandleFunc("GET /api/v1/users/{name}", a.getUser)
	mux.HandleFunc("PATCH /api/v1/users/{name}", a.updateUser)
	mux.HandleFunc("DELETE /api/v1/users/{name}", a.deleteUser)
	mux.HandleFunc("PUT /api/v1/users/{name}/password", a.setPassword)
	mux.HandleFunc("GET /api/v1/users/{name}/permissions", a.userPermissions)

	mux.HandleFunc("GET /api/v1/groups", a.listGroups)
	mux.HandleFunc("POST /api/v1/groups", a.createGroup)
	mux.HandleFunc("GET /api/v1/groups/{name}", a.getGroup)
	mux.HandleFunc("PUT /api/v1/groups/{name}", a.updateGroup)
	mux.HandleFunc("DELETE /api/v1/groups/{name}", a.deleteGroup)

	mux.HandleFunc("GET /api/v1/permissions", a.listTargets)
	mux.HandleFunc("POST /api/v1/permissions", a.createTarget)
	mux.HandleFunc("GET /api/v1/permissions/{name}", a.getTarget)
	mux.HandleFunc("PUT /api/v1/permissions/{name}", a.updateTarget)
	mux.HandleFunc("DELETE /api/v1/permissions/{name}", a.deleteTarget)

	mux.HandleFunc("GET /api/v1/ci-trust", a.listTrust)
	mux.HandleFunc("GET /api/v1/ci-trust/{name}", a.getTrust)
	mux.HandleFunc("PUT /api/v1/ci-trust/{name}", a.putTrust)
	mux.HandleFunc("DELETE /api/v1/ci-trust/{name}", a.deleteTrust)
}

// selfOrAdmin allows admins, and the user named in the path for their own data.
func (a *api) selfOrAdmin(w http.ResponseWriter, r *http.Request) bool {
	p, err := a.Auth.Authenticated(r)
	if err != nil {
		a.fail(w, err)
		return false
	}
	if p.IsAdmin() || (p.User != nil && p.User.Username == r.PathValue("name")) {
		return true
	}
	a.fail(w, fmt.Errorf("%w: admin rights required", auth.ErrForbidden))
	return false
}

type userList struct {
	Users []*iam.User `json:"users"`
}

func (a *api) listUsers(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	users, err := a.IAM.ListUsers(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, userList{Users: users})
}

func (a *api) createUser(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.NewUser
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	u, err := a.IAM.CreateUser(r.Context(), in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "user.create", u.Username, map[string]any{"kind": u.Kind, "admin": u.Admin})
	w.Header().Set("Location", "/api/v1/users/"+u.Username)
	httpx.JSON(w, http.StatusCreated, u)
}

func (a *api) getUser(w http.ResponseWriter, r *http.Request) {
	if !a.selfOrAdmin(w, r) {
		return
	}
	u, err := a.IAM.GetUser(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, u)
}

func (a *api) updateUser(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var p iam.UserPatch
	if err := decode(r, &p); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	cur, err := a.IAM.GetUser(r.Context(), name)
	if err != nil {
		a.fail(w, err)
		return
	}
	// The store refuses to leave no enabled admin, under the lock SCIM's disables take too.
	u, warnings, err := a.IAM.UpdateUserWithWarnings(r.Context(), name, p)
	if err != nil {
		a.fail(w, err)
		return
	}
	details := map[string]any{}
	if p.Admin != nil {
		details["admin"] = *p.Admin
	}
	if p.Disabled != nil {
		details["disabled"] = *p.Disabled
	}
	action := "user.update"
	if p.Disabled != nil && *p.Disabled != cur.Disabled {
		action = map[bool]string{true: "user.disable", false: "user.enable"}[*p.Disabled]
	}
	if len(warnings) > 0 {
		details["warnings"] = warnings
	}
	a.audit(r, action, u.Username, details)
	httpx.JSON(w, http.StatusOK, userWithWarnings{User: u, Warnings: warnings})
}

// userWithWarnings is a user, and what the change that returns it should tell the admin: an enable that the
// identity provider's deactivation (SCIM) turned into its disable, say.
type userWithWarnings struct {
	*iam.User
	Warnings []string `json:"warnings,omitempty"`
}

func (a *api) deleteUser(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	name := r.PathValue("name")
	cur, err := a.IAM.GetUser(r.Context(), name)
	if err == nil {
		err = a.IAM.DeleteUser(r.Context(), name) // refuses the last enabled admin
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "user.delete", cur.Username, nil)
	w.WriteHeader(http.StatusNoContent)
}

type setPasswordRequest struct {
	Password string `json:"password"`
	// RevokeKeys revokes the user's API keys with the reset; true when left out.
	RevokeKeys *bool `json:"revokeKeys,omitempty"`
}

func (a *api) setPassword(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in setPasswordRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	revoked, err := a.IAM.SetPassword(r.Context(), r.PathValue("name"), in.Password, in.RevokeKeys == nil || *in.RevokeKeys)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "user.password", r.PathValue("name"), map[string]any{"reset": true, "keysRevoked": revoked})
	w.WriteHeader(http.StatusNoContent)
}

// RepoPermissions is one row of the "what can this user do" view.
type RepoPermissions struct {
	Repository string       `json:"repository"`
	Actions    []iam.Action `json:"actions"`
	Reasons    []iam.Reason `json:"reasons"`
	Anonymous  bool         `json:"anonymousRead,omitempty"`
	Admin      bool         `json:"admin,omitempty"`
}

type permissionsView struct {
	User         string            `json:"user"`
	Admin        bool              `json:"admin"`
	Disabled     bool              `json:"disabled"`
	Repositories []RepoPermissions `json:"repositories"`
	// Builds are the grants on build names (ADR 0022) that apply to the user.
	Builds []iam.Reason `json:"builds"`
}

// userPermissions shows the effective permissions of a user on every repository, and which grants give them.
func (a *api) userPermissions(w http.ResponseWriter, r *http.Request) {
	if !a.selfOrAdmin(w, r) {
		return
	}
	ctx := r.Context()
	u, err := a.IAM.GetUser(ctx, r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	groups, err := a.IAM.GroupIDs(ctx, u.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	all, err := a.IAM.ListGroups(ctx)
	if err != nil {
		a.fail(w, err)
		return
	}
	names := map[int64]string{}
	for _, g := range all {
		names[g.ID] = g.Name
	}
	pol, err := a.IAM.Policy(ctx)
	if err != nil {
		a.fail(w, err)
		return
	}
	repos, err := a.Repos.List(ctx)
	if err != nil {
		a.fail(w, err)
		return
	}
	who := &auth.Principal{Method: auth.MethodSession, User: u, Groups: groups}
	sub := iam.Subject{UserID: u.ID, GroupIDs: groups}
	out := permissionsView{User: u.Username, Admin: u.Admin, Disabled: u.Disabled, Repositories: []RepoPermissions{},
		Builds: pol.ExplainBuilds(sub, names)}
	for _, rp := range repos {
		row := RepoPermissions{Repository: rp.Name, Actions: []iam.Action{}, Reasons: pol.Explain(sub, names, rp.Name),
			Anonymous: rp.AnonymousRead, Admin: u.Admin}
		for _, act := range iam.Actions {
			ok, err := a.Auth.Allowed(ctx, who, rp, "", act)
			if err != nil {
				a.fail(w, err)
				return
			}
			if ok {
				row.Actions = append(row.Actions, act)
			}
		}
		if row.Reasons == nil {
			row.Reasons = []iam.Reason{}
		}
		if len(row.Actions) > 0 {
			out.Repositories = append(out.Repositories, row)
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// Groups.

type groupList struct {
	Groups []*iam.Group `json:"groups"`
}

func (a *api) listGroups(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	gs, err := a.IAM.ListGroups(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, groupList{Groups: gs})
}

func (a *api) createGroup(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.Group
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	g, err := a.IAM.CreateGroup(r.Context(), &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.create", g.Name, map[string]any{"members": g.Members, "externalNames": g.ExternalNames})
	w.Header().Set("Location", "/api/v1/groups/"+g.Name)
	httpx.JSON(w, http.StatusCreated, g)
}

func (a *api) getGroup(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	g, err := a.IAM.GetGroup(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, g)
}

func (a *api) updateGroup(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.Group
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		a.fail(w, fmt.Errorf("%w: groups cannot be renamed", iam.ErrInvalid))
		return
	}
	g, err := a.IAM.UpdateGroup(r.Context(), name, &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.update", g.Name, map[string]any{"members": g.Members, "externalNames": g.ExternalNames})
	httpx.JSON(w, http.StatusOK, g)
}

func (a *api) deleteGroup(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	if err := a.IAM.DeleteGroup(r.Context(), r.PathValue("name")); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "group.delete", r.PathValue("name"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// Permission targets.

type targetList struct {
	Targets []*iam.Target `json:"permissions"`
}

func (a *api) listTargets(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	ts, err := a.IAM.ListTargets(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, targetList{Targets: ts})
}

func grantSummary(t *iam.Target) []map[string]any {
	out := make([]map[string]any, 0, len(t.Grants))
	for _, g := range t.Grants {
		m := map[string]any{"actions": g.Actions}
		switch {
		case g.Everyone:
			m["everyone"] = true
		case g.User != "":
			m["user"] = g.User
		default:
			m["group"] = g.Group
		}
		out = append(out, m)
	}
	return out
}

func (a *api) createTarget(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.Target
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	t, err := a.IAM.CreateTarget(r.Context(), &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "permission.create", t.Name, map[string]any{"repositories": t.Repositories, "paths": t.Paths, "builds": t.Builds,
		"grants": grantSummary(t)})
	w.Header().Set("Location", "/api/v1/permissions/"+t.Name)
	httpx.JSON(w, http.StatusCreated, t)
}

func (a *api) getTarget(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	t, err := a.IAM.GetTarget(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, t)
}

func (a *api) updateTarget(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.Target
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		a.fail(w, fmt.Errorf("%w: permission targets cannot be renamed", iam.ErrInvalid))
		return
	}
	t, err := a.IAM.UpdateTarget(r.Context(), name, &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "permission.update", t.Name, map[string]any{"repositories": t.Repositories, "paths": t.Paths, "builds": t.Builds,
		"grants": grantSummary(t)})
	httpx.JSON(w, http.StatusOK, t)
}

func (a *api) deleteTarget(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	if err := a.IAM.DeleteTarget(r.Context(), r.PathValue("name")); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "permission.delete", r.PathValue("name"), nil)
	w.WriteHeader(http.StatusNoContent)
}

// Keyless CI trust rules.

type trustList struct {
	Rules []*iam.TrustRule `json:"rules"`
}

func (a *api) listTrust(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	rules, err := a.IAM.ListTrustRules(r.Context(), "")
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, trustList{Rules: rules})
}

func (a *api) getTrust(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	rule, err := a.IAM.GetTrustRule(r.Context(), r.PathValue("name"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, rule)
}

func (a *api) putTrust(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	var in iam.TrustRule
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		a.fail(w, fmt.Errorf("%w: the name in the body differs from the URL", iam.ErrInvalid))
		return
	}
	in.Name = name
	rule, err := a.IAM.PutTrustRule(r.Context(), &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "ci-trust.put", rule.Name, map[string]any{"issuer": rule.Issuer, "serviceAccount": rule.ServiceAccount,
		"claims": rule.Claims})
	httpx.JSON(w, http.StatusOK, rule)
}

func (a *api) deleteTrust(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	if err := a.IAM.DeleteTrustRule(r.Context(), r.PathValue("name")); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "ci-trust.delete", r.PathValue("name"), nil)
	w.WriteHeader(http.StatusNoContent)
}
