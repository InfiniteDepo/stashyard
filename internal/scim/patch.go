// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// patchOp is one operation of a PATCH request (RFC 7644 §3.5.2).
type patchOp struct {
	op    string // add, replace or remove
	path  string // as attrName returns it; empty for an operation whose value is an object of attributes
	value any
}

// parsePatch reads a PatchOp message. It accepts what Entra ID and Okta send besides the RFC's own form: op names
// in any case ("Replace"), and attribute names in any case.
func parsePatch(body map[string]any) ([]patchOp, error) {
	o := newObject(body)
	list, ok := o["operations"].([]any)
	if !ok || len(list) == 0 {
		return nil, &iam.SCIMError{Status: 400, Type: "invalidSyntax", Detail: "a PATCH needs a list of Operations"}
	}
	ops := make([]patchOp, 0, len(list))
	for _, e := range list {
		m, ok := e.(map[string]any)
		if !ok {
			return nil, &iam.SCIMError{Status: 400, Type: "invalidSyntax", Detail: "each operation must be an object"}
		}
		eo := newObject(m)
		name, _, _ := eo.str("op")
		name = strings.ToLower(name)
		if name != "add" && name != "replace" && name != "remove" {
			return nil, &iam.SCIMError{Status: 400, Type: "invalidSyntax", Detail: "op must be add, replace or remove"}
		}
		path, _, err := eo.str("path")
		if err != nil {
			return nil, err
		}
		op := patchOp{op: name, path: attrName(path), value: eo["value"]}
		if op.path == "" && name == "remove" {
			return nil, &iam.SCIMError{Status: 400, Type: "noTarget", Detail: "a remove operation needs a path"}
		}
		if op.path == "" {
			if _, ok := op.value.(map[string]any); !ok {
				return nil, &iam.SCIMError{Status: 400, Type: "invalidValue", Detail: "an operation without a path needs an object value"}
			}
		}
		ops = append(ops, op)
	}
	return ops, nil
}

// expand turns an operation without a path into one per attribute of its value (Okta and Entra ID send
// {"op": "replace", "value": {"active": false}}).
func expand(ops []patchOp) []patchOp {
	var out []patchOp
	for _, op := range ops {
		if op.path != "" {
			out = append(out, op)
			continue
		}
		m := op.value.(map[string]any)
		keys := make([]string, 0, len(m))
		for k := range m {
			keys = append(keys, k)
		}
		slices.Sort(keys) // a stable order for attributes given twice in different case
		for _, k := range keys {
			out = append(out, patchOp{op: op.op, path: attrName(k), value: m[k]})
		}
	}
	return out
}

// patchUser applies operations to a user's attributes. Attributes Stashyard does not keep (name parts, title,
// addresses, the enterprise extension) are accepted and ignored, as identity providers send them all.
func patchUser(in *iam.SCIMUser, ops []patchOp) error {
	for _, op := range expand(ops) {
		remove := op.op == "remove"
		str := func() (string, error) {
			if remove || op.value == nil {
				return "", nil
			}
			s, ok := op.value.(string)
			if !ok {
				return "", badValue("%s must be a string", op.path)
			}
			return s, nil
		}
		var err error
		switch {
		case op.path == "username":
			if remove {
				return &iam.SCIMError{Status: 400, Type: "mutability", Detail: "userName cannot be removed"}
			}
			in.UserName, err = str()
		case op.path == "externalid":
			in.ExternalID, err = str()
		case op.path == "displayname":
			in.DisplayName, err = str()
		case op.path == "active":
			if remove {
				continue
			}
			var b bool
			if b, err = boolean("active", op.value); err == nil {
				in.Active = &b
			}
		case op.path == "emails":
			in.Email = ""
			if !remove {
				in.Email, err = primaryEmail(op.value)
			}
		case strings.HasPrefix(op.path, "emails["):
			// emails[type eq "work"].value, which Entra ID sends.
			in.Email, err = str()
		}
		if err != nil {
			return err
		}
	}
	return nil
}

// memberEdit collects member changes in order, so that a later operation on a member overrides an earlier one.
type memberEdit struct {
	replace *[]int64
	add     []int64
	remove  []int64
}

func (e *memberEdit) set(ids []int64) {
	ids = slices.Clone(ids)
	e.replace, e.add, e.remove = &ids, nil, nil
}

func (e *memberEdit) addIDs(ids []int64) {
	for _, id := range ids {
		if e.replace != nil {
			if !slices.Contains(*e.replace, id) {
				*e.replace = append(*e.replace, id)
			}
			continue
		}
		e.remove = slices.DeleteFunc(e.remove, func(x int64) bool { return x == id })
		if !slices.Contains(e.add, id) {
			e.add = append(e.add, id)
		}
	}
}

func (e *memberEdit) removeIDs(ids []int64) {
	for _, id := range ids {
		if e.replace != nil {
			*e.replace = slices.DeleteFunc(*e.replace, func(x int64) bool { return x == id })
			continue
		}
		e.add = slices.DeleteFunc(e.add, func(x int64) bool { return x == id })
		if !slices.Contains(e.remove, id) {
			e.remove = append(e.remove, id)
		}
	}
}

// patchGroup turns PATCH operations on a group into a change.
func patchGroup(ops []patchOp) (iam.SCIMGroupChange, error) {
	var (
		ch    iam.SCIMGroupChange
		edits memberEdit
	)
	for _, op := range expand(ops) {
		remove := op.op == "remove"
		switch {
		case op.path == "displayname":
			if remove {
				return ch, &iam.SCIMError{Status: 400, Type: "mutability", Detail: "displayName cannot be removed"}
			}
			s, ok := op.value.(string)
			if !ok {
				return ch, badValue("displayName must be a string")
			}
			ch.DisplayName = &s
		case op.path == "externalid":
			s, _ := op.value.(string)
			if remove {
				s = ""
			}
			ch.ExternalID = &s
		case op.path == "members":
			ids, err := memberIDs(op.value)
			if err != nil {
				return ch, err
			}
			switch {
			case op.op == "replace", remove && op.value == nil:
				edits.set(ids) // remove without a value removes every member
			case remove:
				edits.removeIDs(ids)
			default:
				edits.addIDs(ids)
			}
		case strings.HasPrefix(op.path, "members[") && strings.HasSuffix(op.path, "]"):
			// members[value eq "id"], which Entra ID sends to remove one member.
			conds, err := parseFilter(op.path[len("members["):len(op.path)-1], "value")
			if err != nil {
				return ch, &iam.SCIMError{Status: 400, Type: "invalidPath", Detail: "unsupported path " + op.path}
			}
			ids, err := memberIDs(any([]any{map[string]any{"value": conds[0].Value}}))
			if err != nil {
				return ch, err
			}
			if !remove {
				return ch, &iam.SCIMError{Status: 400, Type: "invalidPath", Detail: "only remove takes a member filter"}
			}
			edits.removeIDs(ids)
		case op.path == "id", op.path == "schemas", op.path == "meta":
		default:
			return ch, &iam.SCIMError{Status: 400, Type: "invalidPath", Detail: "unsupported path " + op.path}
		}
	}
	ch.Replace, ch.Add, ch.Remove = edits.replace, edits.add, edits.remove
	return ch, nil
}
