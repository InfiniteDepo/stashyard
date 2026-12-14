// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// Schema and message URNs (RFC 7643, RFC 7644).
const (
	schemaUser       = "urn:ietf:params:scim:schemas:core:2.0:User"
	schemaGroup      = "urn:ietf:params:scim:schemas:core:2.0:Group"
	schemaEnterprise = "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User"
	msgList          = "urn:ietf:params:scim:api:messages:2.0:ListResponse"
	msgError         = "urn:ietf:params:scim:api:messages:2.0:Error"
	msgPatch         = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
	schemaSPConfig   = "urn:ietf:params:scim:schemas:core:2.0:ServiceProviderConfig"
	schemaResType    = "urn:ietf:params:scim:schemas:core:2.0:ResourceType"
	schemaSchema     = "urn:ietf:params:scim:schemas:core:2.0:Schema"
)

type meta struct {
	ResourceType string `json:"resourceType"`
	Created      string `json:"created,omitempty"`
	LastModified string `json:"lastModified,omitempty"`
	Location     string `json:"location"`
}

type email struct {
	Value   string `json:"value"`
	Type    string `json:"type,omitempty"`
	Primary bool   `json:"primary,omitempty"`
}

type userResource struct {
	Schemas     []string `json:"schemas"`
	ID          string   `json:"id"`
	ExternalID  string   `json:"externalId,omitempty"`
	UserName    string   `json:"userName"`
	DisplayName string   `json:"displayName,omitempty"`
	Name        *struct {
		Formatted string `json:"formatted,omitempty"`
	} `json:"name,omitempty"`
	Active bool    `json:"active"`
	Emails []email `json:"emails,omitempty"`
	Meta   meta    `json:"meta"`
}

func stamp(t time.Time) string { return t.UTC().Format(time.RFC3339) }

func (h *Handler) userJSON(u *iam.User) userResource {
	out := userResource{Schemas: []string{schemaUser}, ID: strconv.FormatInt(u.ID, 10), UserName: u.Username,
		DisplayName: u.DisplayName, Active: !u.Disabled,
		Meta: meta{ResourceType: "User", Created: stamp(u.CreatedAt), LastModified: stamp(u.UpdatedAt),
			Location: h.base + "/Users/" + strconv.FormatInt(u.ID, 10)}}
	if u.SCIM != nil {
		out.UserName, out.ExternalID = u.SCIM.UserName, u.SCIM.ExternalID
	}
	if u.DisplayName != "" {
		out.Name = &struct {
			Formatted string `json:"formatted,omitempty"`
		}{u.DisplayName}
	}
	if u.Email != "" {
		out.Emails = []email{{Value: u.Email, Type: "work", Primary: true}}
	}
	return out
}

type memberRef struct {
	Value   string `json:"value"`
	Display string `json:"display,omitempty"`
	Ref     string `json:"$ref,omitempty"`
}

type groupResource struct {
	Schemas     []string     `json:"schemas"`
	ID          string       `json:"id"`
	ExternalID  string       `json:"externalId,omitempty"`
	DisplayName string       `json:"displayName"`
	Members     *[]memberRef `json:"members,omitempty"`
	Meta        meta         `json:"meta"`
}

func (h *Handler) groupJSON(g *iam.SCIMGroup, withMembers bool) groupResource {
	id := strconv.FormatInt(g.Group.ID, 10)
	out := groupResource{Schemas: []string{schemaGroup}, ID: id, DisplayName: g.Group.SCIM.DisplayName,
		ExternalID: g.Group.SCIM.ExternalID,
		Meta: meta{ResourceType: "Group", Created: stamp(g.Group.CreatedAt), LastModified: stamp(g.Group.UpdatedAt),
			Location: h.base + "/Groups/" + id}}
	if withMembers {
		ms := make([]memberRef, 0, len(g.Members))
		for _, m := range g.Members {
			v := strconv.FormatInt(m.ID, 10)
			ms = append(ms, memberRef{Value: v, Display: m.UserName, Ref: h.base + "/Users/" + v})
		}
		out.Members = &ms
	}
	return out
}

// object is a JSON object with its attribute names as attrName returns them, since SCIM attribute names are
// case-insensitive.
type object map[string]any

func newObject(m map[string]any) object {
	o := object{}
	for k, v := range m {
		o[attrName(k)] = v
	}
	// The enterprise extension's attributes are kept with their URN; Stashyard does not use them.
	return o
}

func (o object) str(k string) (string, bool, error) {
	v, ok := o[k]
	if !ok || v == nil {
		return "", false, nil
	}
	s, isStr := v.(string)
	if !isStr {
		return "", true, badValue("%s must be a string", k)
	}
	return s, true, nil
}

func badValue(format string, args ...any) error {
	return &iam.SCIMError{Status: 400, Type: "invalidValue", Detail: fmt.Sprintf(format, args...)}
}

// boolean reads a SCIM boolean. Entra ID sends booleans in PATCH values as the strings "True" and "False".
func boolean(k string, v any) (bool, error) {
	switch t := v.(type) {
	case bool:
		return t, nil
	case string:
		switch strings.ToLower(t) {
		case "true":
			return true, nil
		case "false":
			return false, nil
		}
	}
	return false, badValue("%s must be true or false", k)
}

// userFromObject reads a User resource of a POST or PUT. Unknown attributes (title, addresses, the enterprise
// extension and the like) are accepted and ignored; Stashyard keeps userName, externalId, displayName, the primary
// email and active.
func userFromObject(o object) (iam.SCIMUser, error) {
	var in iam.SCIMUser
	var err error
	if in.UserName, _, err = o.str("username"); err != nil {
		return in, err
	}
	if strings.TrimSpace(in.UserName) == "" {
		return in, badValue("userName is required")
	}
	if in.ExternalID, _, err = o.str("externalid"); err != nil {
		return in, err
	}
	if in.DisplayName, _, err = o.str("displayname"); err != nil {
		return in, err
	}
	if in.DisplayName == "" {
		in.DisplayName = nameFrom(o["name"])
	}
	if v, ok := o["emails"]; ok && v != nil {
		if in.Email, err = primaryEmail(v); err != nil {
			return in, err
		}
	}
	if v, ok := o["active"]; ok && v != nil {
		active, err := boolean("active", v)
		if err != nil {
			return in, err
		}
		in.Active = &active
	}
	return in, nil
}

// nameFrom builds a display name from a SCIM name: formatted, or the given and family names.
func nameFrom(v any) string {
	m, ok := v.(map[string]any)
	if !ok {
		return ""
	}
	n := newObject(m)
	if f, _, _ := n.str("formatted"); f != "" {
		return f
	}
	given, _, _ := n.str("givenname")
	family, _, _ := n.str("familyname")
	return strings.TrimSpace(given + " " + family)
}

// primaryEmail returns the primary email, else the work one, else the first.
func primaryEmail(v any) (string, error) {
	list, ok := v.([]any)
	if !ok {
		return "", badValue("emails must be a list")
	}
	var first, work, primary string
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return "", badValue("emails must be a list of objects")
		}
		o := newObject(m)
		val, _, err := o.str("value")
		if err != nil {
			return "", err
		}
		if first == "" {
			first = val
		}
		if t, _, _ := o.str("type"); strings.EqualFold(t, "work") && work == "" {
			work = val
		}
		if p, ok := o["primary"]; ok {
			if b, err := boolean("primary", p); err == nil && b && primary == "" {
				primary = val
			}
		}
	}
	for _, v := range []string{primary, work, first} {
		if v != "" {
			return v, nil
		}
	}
	return "", nil
}

// userOf returns a user's current SCIM attributes, for a PATCH to change.
func userOf(u *iam.User) iam.SCIMUser {
	in := iam.SCIMUser{UserName: u.Username, DisplayName: u.DisplayName, Email: u.Email}
	if u.SCIM != nil {
		in.UserName, in.ExternalID = u.SCIM.UserName, u.SCIM.ExternalID
	}
	return in
}

// memberIDs reads a list of member references ({"value": "<id>"}).
func memberIDs(v any) ([]int64, error) {
	if v == nil {
		return []int64{}, nil
	}
	list, ok := v.([]any)
	if !ok {
		if m, isObj := v.(map[string]any); isObj {
			list = []any{m} // a single member, as some clients send it
		} else {
			return nil, badValue("members must be a list")
		}
	}
	out := make([]int64, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, badValue("members must be objects with a value")
		}
		val, _, err := newObject(m).str("value")
		if err != nil {
			return nil, err
		}
		id, err := strconv.ParseInt(val, 10, 64)
		if err != nil {
			return nil, badValue("member %q is not a user this provider provisioned", val)
		}
		out = append(out, id)
	}
	return out, nil
}
