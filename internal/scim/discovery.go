// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"net/http"
	"strings"
)

// The discovery endpoints (RFC 7644 §4) tell a SCIM client what Stashyard supports: PATCH and filters (eq, and),
// no bulk, sorting, ETags or password changes.

func (h *Handler) serviceProviderConfig(w http.ResponseWriter, r *http.Request, _ *call) {
	type supported struct {
		Supported bool `json:"supported"`
	}
	write(w, http.StatusOK, map[string]any{
		"schemas":        []string{schemaSPConfig},
		"patch":          supported{true},
		"bulk":           map[string]any{"supported": false, "maxOperations": 0, "maxPayloadSize": 0},
		"filter":         map[string]any{"supported": true, "maxResults": maxCount},
		"changePassword": supported{false},
		"sort":           supported{false},
		"etag":           supported{false},
		"authenticationSchemes": []map[string]any{{
			"type": "oauthbearertoken", "name": "Bearer token", "primary": true,
			"description": "A SCIM token made in Stashyard for one identity provider (stashyard admin scim create-token).",
		}},
		"meta": map[string]any{"resourceType": "ServiceProviderConfig", "location": h.withBase(r).base + "/ServiceProviderConfig"},
	})
}

func (h *Handler) resourceTypeList(r *http.Request) []map[string]any {
	base := h.withBase(r).base
	return []map[string]any{
		{"schemas": []string{schemaResType}, "id": "User", "name": "User", "endpoint": "/Users", "schema": schemaUser,
			"schemaExtensions": []any{}, "meta": map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/User"}},
		{"schemas": []string{schemaResType}, "id": "Group", "name": "Group", "endpoint": "/Groups", "schema": schemaGroup,
			"schemaExtensions": []any{}, "meta": map[string]any{"resourceType": "ResourceType", "location": base + "/ResourceTypes/Group"}},
	}
}

func (h *Handler) resourceTypes(w http.ResponseWriter, r *http.Request, _ *call) {
	all := h.resourceTypeList(r)
	items := make([]any, len(all))
	for i, t := range all {
		items[i] = t
	}
	write(w, http.StatusOK, list(len(items), 1, items))
}

func (h *Handler) resourceType(w http.ResponseWriter, r *http.Request, _ *call) {
	for _, t := range h.resourceTypeList(r) {
		if strings.EqualFold(t["id"].(string), r.PathValue("id")) {
			write(w, http.StatusOK, t)
			return
		}
	}
	h.fail(w, errNotFoundResource)
}

func attribute(name, typ string, required bool, mutability, uniqueness string, sub ...map[string]any) map[string]any {
	a := map[string]any{"name": name, "type": typ, "multiValued": false, "required": required, "caseExact": false,
		"mutability": mutability, "returned": "default", "uniqueness": uniqueness}
	if len(sub) > 0 {
		a["subAttributes"] = sub
	}
	return a
}

func multi(a map[string]any) map[string]any {
	a["multiValued"] = true
	return a
}

func (h *Handler) schemaList(r *http.Request) []map[string]any {
	base := h.withBase(r).base
	return []map[string]any{
		{"schemas": []string{schemaSchema}, "id": schemaUser, "name": "User", "description": "A Stashyard user",
			"attributes": []map[string]any{
				attribute("userName", "string", true, "readWrite", "server"),
				attribute("externalId", "string", false, "readWrite", "none"),
				attribute("displayName", "string", false, "readWrite", "none"),
				attribute("name", "complex", false, "readWrite", "none", attribute("formatted", "string", false, "readWrite", "none"),
					attribute("givenName", "string", false, "writeOnly", "none"), attribute("familyName", "string", false, "writeOnly", "none")),
				attribute("active", "boolean", false, "readWrite", "none"),
				multi(attribute("emails", "complex", false, "readWrite", "none", attribute("value", "string", false, "readWrite", "none"),
					attribute("type", "string", false, "readWrite", "none"), attribute("primary", "boolean", false, "readWrite", "none"))),
			},
			"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + schemaUser}},
		{"schemas": []string{schemaSchema}, "id": schemaGroup, "name": "Group", "description": "A Stashyard group",
			"attributes": []map[string]any{
				attribute("displayName", "string", true, "readWrite", "server"),
				attribute("externalId", "string", false, "readWrite", "none"),
				multi(attribute("members", "complex", false, "readWrite", "none", attribute("value", "string", false, "immutable", "none"),
					attribute("display", "string", false, "readOnly", "none"))),
			},
			"meta": map[string]any{"resourceType": "Schema", "location": base + "/Schemas/" + schemaGroup}},
	}
}

func (h *Handler) schemas(w http.ResponseWriter, r *http.Request, _ *call) {
	all := h.schemaList(r)
	items := make([]any, len(all))
	for i, s := range all {
		items[i] = s
	}
	write(w, http.StatusOK, list(len(items), 1, items))
}

func (h *Handler) schema(w http.ResponseWriter, r *http.Request, _ *call) {
	for _, s := range h.schemaList(r) {
		if strings.EqualFold(s["id"].(string), r.PathValue("id")) {
			write(w, http.StatusOK, s)
			return
		}
	}
	h.fail(w, errNotFoundResource)
}
