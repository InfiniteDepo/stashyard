// SPDX-License-Identifier: Apache-2.0

// Package scim serves SCIM 2.0 provisioning (RFC 7643, RFC 7644) at /scim/v2, so that identity providers such as
// Entra ID and Okta create, change, disable and delete Stashyard users and groups as they change in the directory
// (requirements §7.2, ADR 0019, docs/how-to/scim.md). Each request needs a SCIM bearer token, which is bound to one
// OIDC or SAML provider: the request acts on that provider's users and groups only. SCIM tokens are accepted
// nowhere else, and no other credential (API key, session, password, bootstrap token) is accepted here.
package scim

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/metrics"
)

// maxBody bounds request bodies; a PATCH of a large group's members is the largest.
const maxBody = 4 << 20

// maxCount caps a list's page size.
const maxCount = 1000

// Providers tells which OIDC and SAML providers are configured (sso.SSO).
type Providers interface {
	// SCIMSource returns the user source of provider name, and whether it is configured.
	SCIMSource(name string) (string, bool)
}

// ConfigToken is a SCIM token from the node configuration (auth.scim.tokens), never stored in the database.
type ConfigToken struct {
	Provider string
	Token    string
}

// Options are the handler's collaborators.
type Options struct {
	Store     *iam.Store
	Providers Providers
	Tokens    []ConfigToken
	// PublicURL is the cluster's external base URL, for resource locations; empty uses the request's host.
	PublicURL string
	Audit     *audit.Log
	// ClientIP returns a request's client address for the audit log.
	ClientIP func(*http.Request) string
	Logger   *slog.Logger
}

// Handler serves /scim/v2.
type Handler struct {
	opts Options
	base string // the /scim/v2 URL of the request being served, on the copy withBase returns
}

// New returns a Handler.
func New(opts Options) *Handler {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.ClientIP == nil {
		opts.ClientIP = func(r *http.Request) string { return r.RemoteAddr }
	}
	return &Handler{opts: opts}
}

// Register adds the SCIM routes to mux.
func (h *Handler) Register(mux *http.ServeMux) {
	mux.Handle("GET /scim/v2/ServiceProviderConfig", h.serve("ServiceProviderConfig", h.serviceProviderConfig))
	mux.Handle("GET /scim/v2/ResourceTypes", h.serve("ResourceTypes", h.resourceTypes))
	mux.Handle("GET /scim/v2/ResourceTypes/{id}", h.serve("ResourceTypes", h.resourceType))
	mux.Handle("GET /scim/v2/Schemas", h.serve("Schemas", h.schemas))
	mux.Handle("GET /scim/v2/Schemas/{id}", h.serve("Schemas", h.schema))
	mux.Handle("GET /scim/v2/Users", h.serve("Users", h.listUsers))
	mux.Handle("POST /scim/v2/Users", h.serve("Users", h.createUser))
	mux.Handle("GET /scim/v2/Users/{id}", h.serve("Users", h.getUser))
	mux.Handle("PUT /scim/v2/Users/{id}", h.serve("Users", h.replaceUser))
	mux.Handle("PATCH /scim/v2/Users/{id}", h.serve("Users", h.patchUser))
	mux.Handle("DELETE /scim/v2/Users/{id}", h.serve("Users", h.deleteUser))
	mux.Handle("GET /scim/v2/Groups", h.serve("Groups", h.listGroups))
	mux.Handle("POST /scim/v2/Groups", h.serve("Groups", h.createGroup))
	mux.Handle("GET /scim/v2/Groups/{id}", h.serve("Groups", h.getGroup))
	mux.Handle("PUT /scim/v2/Groups/{id}", h.serve("Groups", h.replaceGroup))
	mux.Handle("PATCH /scim/v2/Groups/{id}", h.serve("Groups", h.patchGroup))
	mux.Handle("DELETE /scim/v2/Groups/{id}", h.serve("Groups", h.deleteGroup))
	mux.Handle("/scim/", h.serve("other", func(w http.ResponseWriter, _ *http.Request, _ *call) {
		h.fail(w, &iam.SCIMError{Status: http.StatusNotFound, Detail: "no such SCIM endpoint; bulk requests are not supported"})
	}))
}

// call is one authenticated SCIM request.
type call struct {
	scope iam.SCIMScope
	// token names the token used, for the audit log: its id, or "config" for a node configuration token.
	token string
}

func (c *call) actor() string { return "scim:" + c.scope.Provider }

type statusWriter struct {
	http.ResponseWriter
	code int
}

func (s *statusWriter) WriteHeader(code int) {
	s.code = code
	s.ResponseWriter.WriteHeader(code)
}

// serve authenticates the request and counts it.
func (h *Handler) serve(resource string, f func(http.ResponseWriter, *http.Request, *call)) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sw := &statusWriter{ResponseWriter: w, code: http.StatusOK}
		c, err := h.authenticate(r)
		provider := ""
		if c != nil {
			provider = c.scope.Provider
		}
		defer func() {
			metrics.SCIMRequests.WithLabelValues(provider, resource, r.Method, strconv.Itoa(sw.code)).Inc()
		}()
		if errors.Is(err, errTokenCheck) {
			// The token could not be checked (the database is unreachable, say): not the client's fault, and worth
			// a retry. The cause is logged, not sent.
			sw.Header().Set("Retry-After", "10")
			h.fail(sw, &iam.SCIMError{Status: http.StatusServiceUnavailable,
				Detail: "the SCIM token cannot be checked right now; retry later"})
			return
		}
		if err != nil {
			sw.Header().Set("WWW-Authenticate", `Bearer realm="stashyard-scim"`)
			h.fail(sw, &iam.SCIMError{Status: http.StatusUnauthorized, Detail: err.Error()})
			return
		}
		f(sw, r, c)
	})
}

var errNotFoundResource = &iam.SCIMError{Status: http.StatusNotFound, Detail: "resource not found"}

// errTokenCheck: checking a SCIM token failed for a reason other than the token (a database error).
var errTokenCheck = errors.New("scim: token check failed")

var errNoToken = errors.New("a SCIM bearer token is required; API keys, sessions and passwords are not accepted here")

// authenticate accepts only a SCIM token: one from the node configuration, or one stored (hashed) in the database.
func (h *Handler) authenticate(r *http.Request) (*call, error) {
	hdr := r.Header.Get("Authorization")
	scheme, secret, ok := strings.Cut(hdr, " ")
	if !ok || !strings.EqualFold(scheme, "Bearer") {
		return nil, errNoToken
	}
	secret = strings.TrimSpace(secret)
	if secret == "" {
		return nil, errNoToken
	}
	var c *call
	for _, t := range h.opts.Tokens {
		if subtle.ConstantTimeCompare([]byte(secret), []byte(t.Token)) == 1 {
			c = &call{scope: iam.SCIMScope{Provider: t.Provider}, token: "config"}
		}
	}
	if c == nil {
		if !strings.HasPrefix(secret, iam.SCIMTokenPrefix) {
			return nil, errNoToken
		}
		t, err := h.opts.Store.ResolveSCIMToken(r.Context(), secret)
		if errors.Is(err, iam.ErrNotFound) {
			return nil, errors.New("invalid or revoked SCIM token")
		}
		if err != nil {
			h.opts.Logger.Error("scim: check a SCIM token", "err", err)
			return nil, errTokenCheck
		}
		c = &call{scope: iam.SCIMScope{Provider: t.Provider}, token: strconv.FormatInt(t.ID, 10)}
	}
	src, ok := h.opts.Providers.SCIMSource(c.scope.Provider)
	if !ok {
		return nil, fmt.Errorf("the SCIM token's provider %q is not an OIDC or SAML provider of this server", c.scope.Provider)
	}
	c.scope.Source = src
	return c, nil
}

func (h *Handler) baseURL(r *http.Request) string {
	if h.opts.PublicURL != "" {
		return strings.TrimSuffix(h.opts.PublicURL, "/") + "/scim/v2"
	}
	scheme := "http"
	if r.TLS != nil {
		scheme = "https"
	}
	return scheme + "://" + r.Host + "/scim/v2"
}

// write sends a SCIM JSON response.
func write(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/scim+json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

type errorBody struct {
	Schemas  []string `json:"schemas"`
	Status   string   `json:"status"`
	ScimType string   `json:"scimType,omitempty"`
	Detail   string   `json:"detail"`
}

// fail writes err as a SCIM error. A server error's detail is not sent (httpx.Message logs it).
func (h *Handler) fail(w http.ResponseWriter, err error) {
	var se *iam.SCIMError
	if !errors.As(err, &se) {
		status := httpx.Status(err)
		se = &iam.SCIMError{Status: status, Detail: httpx.Message(w, h.opts.Logger, status, err)}
		switch status {
		case http.StatusConflict:
			se.Type = "uniqueness"
		case http.StatusBadRequest:
			se.Type = "invalidValue"
		}
	}
	write(w, se.Status, errorBody{Schemas: []string{msgError}, Status: strconv.Itoa(se.Status), ScimType: se.Type, Detail: se.Detail})
}

// decodeBody reads a JSON object body.
func decodeBody(r *http.Request) (map[string]any, error) {
	var m map[string]any
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	if err := dec.Decode(&m); err != nil || m == nil {
		return nil, &iam.SCIMError{Status: http.StatusBadRequest, Type: "invalidSyntax", Detail: "the body must be a JSON object"}
	}
	return m, nil
}

func pathID(r *http.Request) (int64, error) {
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		return 0, errNotFoundResource
	}
	return id, nil
}

// audit records a change a SCIM client made.
func (h *Handler) audit(ctx context.Context, r *http.Request, c *call, action, target string, details map[string]any) {
	if h.opts.Audit == nil {
		return
	}
	if details == nil {
		details = map[string]any{}
	}
	details["via"] = "scim"
	details["scimToken"] = c.token
	h.opts.Audit.Record(ctx, audit.Entry{Actor: c.actor(), Action: action, Target: target, IP: h.opts.ClientIP(r),
		Success: true, Details: details})
}

// auditUser records what a user change did.
func (h *Handler) auditUser(r *http.Request, c *call, action string, res *iam.SCIMResult) {
	ctx := r.Context()
	name := res.User.Username
	switch {
	case res.Created:
		h.audit(ctx, r, c, "user.create", name, map[string]any{"source": c.scope.Source})
	case res.Adopted:
		h.audit(ctx, r, c, "scim.user.adopt", name, nil)
	case res.Restored:
		h.audit(ctx, r, c, "scim.user.restore", name, nil)
	case action != "":
		h.audit(ctx, r, c, action, name, nil)
	}
	if res.Disabled {
		h.audit(ctx, r, c, "user.disable", name, map[string]any{"keysDisabled": res.KeysDisabled})
	}
	if res.Enabled {
		h.audit(ctx, r, c, "user.enable", name, map[string]any{"keysEnabled": res.KeysEnabled})
	}
}

// pagination reads startIndex and count (RFC 7644 §3.4.2.4): 1-based, count capped at maxCount.
func pagination(r *http.Request) (int, int) {
	q := r.URL.Query()
	start, err := strconv.Atoi(q.Get("startIndex"))
	if err != nil || start < 1 {
		start = 1
	}
	count, err := strconv.Atoi(q.Get("count"))
	if err != nil {
		count = 100
	}
	return start, max(0, min(count, maxCount))
}

type listResponse struct {
	Schemas      []string `json:"schemas"`
	TotalResults int      `json:"totalResults"`
	StartIndex   int      `json:"startIndex"`
	ItemsPerPage int      `json:"itemsPerPage"`
	Resources    []any    `json:"Resources"`
}

func list(total, start int, items []any) listResponse {
	return listResponse{Schemas: []string{msgList}, TotalResults: total, StartIndex: start, ItemsPerPage: len(items),
		Resources: items}
}

// Users.

func (h *Handler) listUsers(w http.ResponseWriter, r *http.Request, c *call) {
	var conds []iam.SCIMCond
	if f := r.URL.Query().Get("filter"); f != "" {
		var err error
		if conds, err = parseFilter(f, "username", "externalid", "id"); err != nil {
			h.fail(w, err)
			return
		}
	}
	start, count := pagination(r)
	users, total, err := h.opts.Store.SCIMListUsers(r.Context(), c.scope, conds, start, count)
	if err != nil {
		h.fail(w, err)
		return
	}
	items := make([]any, 0, len(users))
	for _, u := range users {
		items = append(items, h.withBase(r).userJSON(u))
	}
	write(w, http.StatusOK, list(total, start, items))
}

// withBase returns the handler with the request's base URL, for resource locations.
func (h *Handler) withBase(r *http.Request) *Handler {
	hc := *h
	hc.base = h.baseURL(r)
	return &hc
}

func (h *Handler) createUser(w http.ResponseWriter, r *http.Request, c *call) {
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	in, err := userFromObject(newObject(body))
	if err != nil {
		h.fail(w, err)
		return
	}
	res, err := h.opts.Store.SCIMCreateUser(r.Context(), c.scope, in)
	if err != nil {
		h.refused(r, c, err)
		h.fail(w, err)
		return
	}
	h.auditUser(r, c, "", res)
	out := h.withBase(r).userJSON(res.User)
	w.Header().Set("Location", out.Meta.Location)
	write(w, http.StatusCreated, out)
}

func (h *Handler) getUser(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	u, err := h.opts.Store.SCIMGetUser(r.Context(), c.scope, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	write(w, http.StatusOK, h.withBase(r).userJSON(u))
}

func (h *Handler) replaceUser(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	in, err := userFromObject(newObject(body))
	if err != nil {
		h.fail(w, err)
		return
	}
	h.updateUser(w, r, c, id, func(*iam.User) (iam.SCIMUser, error) { return in, nil })
}

func (h *Handler) patchUser(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	ops, err := parsePatch(body)
	if err != nil {
		h.fail(w, err)
		return
	}
	// The PATCH applies to the user as they are in the transaction that saves it: concurrent PATCHes do not undo
	// each other.
	h.updateUser(w, r, c, id, func(u *iam.User) (iam.SCIMUser, error) {
		in := userOf(u)
		err := patchUser(&in, ops)
		return in, err
	})
}

func (h *Handler) updateUser(w http.ResponseWriter, r *http.Request, c *call, id int64,
	patch func(*iam.User) (iam.SCIMUser, error)) {
	ctx := r.Context()
	groups := h.groupIDs(ctx, id) // for the orphan check if this disables the user
	res, err := h.opts.Store.SCIMPatchUser(ctx, c.scope, id, patch)
	if err != nil {
		h.refused(r, c, err)
		h.fail(w, err)
		return
	}
	h.auditUser(r, c, "scim.user.update", res)
	if res.Disabled {
		h.orphans(r, c, groups)
	}
	write(w, http.StatusOK, h.withBase(r).userJSON(res.User))
}

func (h *Handler) deleteUser(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	ctx := r.Context()
	groups := h.groupIDs(ctx, id)
	res, err := h.opts.Store.SCIMDeleteUser(ctx, c.scope, id)
	if err != nil {
		h.refused(r, c, err)
		h.fail(w, err)
		return
	}
	if res.Disabled {
		h.audit(ctx, r, c, "user.disable", res.User.Username, map[string]any{"keysDisabled": res.KeysDisabled})
	}
	h.audit(ctx, r, c, "scim.user.delete", res.User.Username, map[string]any{"keysRevoked": res.KeysRevoked})
	h.orphans(r, c, groups)
	w.WriteHeader(http.StatusNoContent)
}

// groupIDs returns the groups of the user a SCIM id names (an id of a merged user names the account it was merged
// into), for the orphan check; none if they cannot be read, which only skips the check.
func (h *Handler) groupIDs(ctx context.Context, scimID int64) []int64 {
	id, err := h.opts.Store.ResolveSCIMUserID(ctx, scimID)
	if err != nil {
		return nil
	}
	groups, _ := h.opts.Store.GroupIDs(ctx, id)
	return groups
}

// refused audits a change refused because it would disable or delete the last enabled admin: the identity
// provider keeps trying, and an admin should know why the user is not deprovisioned.
func (h *Handler) refused(r *http.Request, c *call, err error) {
	var la *iam.LastAdminError
	if !errors.As(err, &la) {
		return
	}
	h.opts.Logger.Warn("scim: refused to disable or delete the last enabled admin", "user", la.Username,
		"provider", c.scope.Provider, "method", r.Method)
	if h.opts.Audit != nil {
		h.opts.Audit.Record(r.Context(), audit.Entry{Actor: c.actor(), Action: "scim.user.refused", Target: la.Username,
			IP: h.opts.ClientIP(r), Success: false, Details: map[string]any{"reason": la.Error(), "method": r.Method,
				"via": "scim", "scimToken": c.token}})
	}
}

// orphans logs and audits the groups among ids that own service accounts and have no enabled member left.
func (h *Handler) orphans(r *http.Request, c *call, ids []int64) {
	names, err := h.opts.Store.OrphanedOwnerGroups(r.Context(), ids)
	if err != nil {
		h.opts.Logger.Warn("scim: check groups owning service accounts", "err", err)
		return
	}
	for _, n := range names {
		h.opts.Logger.Warn("a group that owns service accounts has no enabled member left; their keys keep working, "+
			"but nobody can manage them", "group", n, "provider", c.scope.Provider)
		h.audit(r.Context(), r, c, "group.orphaned-service-accounts", n, nil)
	}
}

// Groups.

func excludesMembers(r *http.Request) bool {
	for _, a := range strings.Split(r.URL.Query().Get("excludedAttributes"), ",") {
		if attrName(a) == "members" {
			return true
		}
	}
	return false
}

func (h *Handler) listGroups(w http.ResponseWriter, r *http.Request, c *call) {
	var conds []iam.SCIMCond
	if f := r.URL.Query().Get("filter"); f != "" {
		var err error
		if conds, err = parseFilter(f, "displayname", "externalid", "id"); err != nil {
			h.fail(w, err)
			return
		}
	}
	start, count := pagination(r)
	members := !excludesMembers(r)
	groups, total, err := h.opts.Store.SCIMListGroups(r.Context(), c.scope, conds, start, count, members)
	if err != nil {
		h.fail(w, err)
		return
	}
	items := make([]any, 0, len(groups))
	for _, g := range groups {
		items = append(items, h.withBase(r).groupJSON(g, members))
	}
	write(w, http.StatusOK, list(total, start, items))
}

func groupInput(o object) (string, string, []int64, error) {
	display, _, err := o.str("displayname")
	if err != nil {
		return "", "", nil, err
	}
	ext, _, err := o.str("externalid")
	if err != nil {
		return "", "", nil, err
	}
	members, err := memberIDs(o["members"])
	return display, ext, members, err
}

func (h *Handler) createGroup(w http.ResponseWriter, r *http.Request, c *call) {
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	display, ext, members, err := groupInput(newObject(body))
	if err != nil {
		h.fail(w, err)
		return
	}
	g, err := h.opts.Store.SCIMCreateGroup(r.Context(), c.scope, display, ext, members)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.audit(r.Context(), r, c, "group.create", g.Group.Name, map[string]any{"displayName": display, "members": len(members)})
	out := h.withBase(r).groupJSON(g, true)
	w.Header().Set("Location", out.Meta.Location)
	write(w, http.StatusCreated, out)
}

func (h *Handler) getGroup(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	members := !excludesMembers(r)
	g, err := h.opts.Store.SCIMGetGroup(r.Context(), c.scope, id, members)
	if err != nil {
		h.fail(w, err)
		return
	}
	write(w, http.StatusOK, h.withBase(r).groupJSON(g, members))
}

func (h *Handler) replaceGroup(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	display, ext, members, err := groupInput(newObject(body))
	if err != nil {
		h.fail(w, err)
		return
	}
	g, err := h.updateGroup(r, c, id, iam.SCIMGroupChange{DisplayName: &display, ExternalID: &ext, Replace: &members})
	if err != nil {
		h.fail(w, err)
		return
	}
	write(w, http.StatusOK, h.withBase(r).groupJSON(g, true))
}

func (h *Handler) patchGroup(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	body, err := decodeBody(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	ops, err := parsePatch(body)
	if err != nil {
		h.fail(w, err)
		return
	}
	ch, err := patchGroup(ops)
	if err != nil {
		h.fail(w, err)
		return
	}
	if _, err := h.updateGroup(r, c, id, ch); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (h *Handler) updateGroup(r *http.Request, c *call, id int64, ch iam.SCIMGroupChange) (*iam.SCIMGroup, error) {
	g, err := h.opts.Store.SCIMUpdateGroup(r.Context(), c.scope, id, ch)
	if err != nil {
		return nil, err
	}
	details := map[string]any{}
	if ch.DisplayName != nil {
		details["displayName"] = *ch.DisplayName
	}
	if ch.Replace != nil {
		details["members"] = len(*ch.Replace)
	}
	if len(ch.Add) > 0 {
		details["added"] = len(ch.Add)
	}
	if len(ch.Remove) > 0 {
		details["removed"] = len(ch.Remove)
	}
	h.audit(r.Context(), r, c, "group.update", g.Group.Name, details)
	if ch.Replace != nil || len(ch.Remove) > 0 {
		h.orphans(r, c, []int64{id})
	}
	return g, nil
}

func (h *Handler) deleteGroup(w http.ResponseWriter, r *http.Request, c *call) {
	id, err := pathID(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	name, deleted, err := h.opts.Store.SCIMDeleteGroup(r.Context(), c.scope, id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if deleted {
		h.audit(r.Context(), r, c, "group.delete", name, nil)
	} else {
		h.audit(r.Context(), r, c, "scim.group.unlink", name, nil)
		h.orphans(r, c, []int64{id})
	}
	w.WriteHeader(http.StatusNoContent)
}
