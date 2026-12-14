// SPDX-License-Identifier: Apache-2.0

package scim

import (
	"encoding/json"
	"errors"
	"reflect"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/iam"
)

func scimType(err error) string {
	var se *iam.SCIMError
	if errors.As(err, &se) {
		return se.Type
	}
	return ""
}

func TestParseFilter(t *testing.T) {
	for _, tc := range []struct {
		in   string
		want []iam.SCIMCond
		bad  bool
	}{
		{in: `userName eq "ada@example.com"`, want: []iam.SCIMCond{{Attr: "username", Value: "ada@example.com"}}},
		{in: `USERNAME EQ "Ada"`, want: []iam.SCIMCond{{Attr: "username", Value: "Ada"}}},
		{in: `urn:ietf:params:scim:schemas:core:2.0:User:userName eq "a"`, want: []iam.SCIMCond{{Attr: "username", Value: "a"}}},
		{in: `userName eq "a b" and externalId eq "x\"y"`,
			want: []iam.SCIMCond{{Attr: "username", Value: "a b"}, {Attr: "externalid", Value: `x"y`}}},
		{in: `  userName   eq   "a"  `, want: []iam.SCIMCond{{Attr: "username", Value: "a"}}},
		{in: `userName sw "a"`, bad: true},
		{in: `userName eq "a" or externalId eq "b"`, bad: true},
		{in: `title eq "a"`, bad: true},
		{in: `userName eq a`, bad: true},
		{in: `userName eq "a`, bad: true},
		{in: `userName eq "a\n"`, bad: true},
		{in: `userName pr`, bad: true},
		{in: ``, bad: true},
		// Ten comparisons and 1 KiB at most.
		{in: strings.Repeat(`id eq "1" and `, 9) + `id eq "1"`, want: slices.Repeat([]iam.SCIMCond{{Attr: "id", Value: "1"}}, 10)},
		{in: strings.Repeat(`id eq "1" and `, 10) + `id eq "1"`, bad: true},
		{in: `userName eq "` + strings.Repeat("a", 1010) + `"`, want: []iam.SCIMCond{{Attr: "username", Value: strings.Repeat("a", 1010)}}},
		{in: `userName eq "` + strings.Repeat("a", 1011) + `"`, bad: true},
	} {
		got, err := parseFilter(tc.in, "username", "externalid", "id")
		if tc.bad {
			if scimType(err) != "invalidFilter" {
				t.Errorf("parseFilter(%q) = %v, %v; want invalidFilter", tc.in, got, err)
			}
			continue
		}
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("parseFilter(%q) = %v, %v; want %v", tc.in, got, err, tc.want)
		}
	}
}

func ops(t *testing.T, js string) []patchOp {
	t.Helper()
	var body map[string]any
	if err := json.Unmarshal([]byte(js), &body); err != nil {
		t.Fatal(err)
	}
	o, err := parsePatch(body)
	if err != nil {
		t.Fatalf("parsePatch(%s): %v", js, err)
	}
	return o
}

func TestParsePatchRefuses(t *testing.T) {
	for js, typ := range map[string]string{
		`{}`:                                 "invalidSyntax",
		`{"Operations": []}`:                 "invalidSyntax",
		`{"Operations": ["x"]}`:              "invalidSyntax",
		`{"Operations": [{"op": "move"}]}`:   "invalidSyntax",
		`{"Operations": [{"op": "remove"}]}`: "noTarget",
		`{"Operations": [{"op": "add", "value": "x"}]}`: "invalidValue",
	} {
		var body map[string]any
		if err := json.Unmarshal([]byte(js), &body); err != nil {
			t.Fatal(err)
		}
		if _, err := parsePatch(body); scimType(err) != typ {
			t.Errorf("parsePatch(%s) = %v; want %s", js, err, typ)
		}
	}
}

func TestPatchUser(t *testing.T) {
	in := iam.SCIMUser{UserName: "ada@example.com", DisplayName: "Ada", Email: "ada@example.com"}
	// Entra ID: capitalised ops, a boolean as a string, a filtered email path, attributes Stashyard does not keep.
	err := patchUser(&in, ops(t, `{"Operations": [
		{"op": "Replace", "path": "displayName", "value": "Ada King"},
		{"op": "Add", "path": "emails[type eq \"work\"].value", "value": "ada.king@example.com"},
		{"op": "Replace", "path": "name.familyName", "value": "King"},
		{"op": "Replace", "path": "urn:ietf:params:scim:schemas:extension:enterprise:2.0:User:department", "value": "R&D"},
		{"op": "Replace", "path": "active", "value": "False"}]}`))
	if err != nil {
		t.Fatal(err)
	}
	if in.DisplayName != "Ada King" || in.Email != "ada.king@example.com" || in.Active == nil || *in.Active {
		t.Fatalf("after Entra ID ops: %+v", in)
	}
	// Okta: an operation without a path.
	if err := patchUser(&in, ops(t, `{"Operations": [{"op": "replace", "value": {"active": true, "externalId": "00u1"}}]}`)); err != nil {
		t.Fatal(err)
	}
	if !*in.Active || in.ExternalID != "00u1" {
		t.Fatalf("after Okta op: %+v", in)
	}
	// A PATCH that does not mention active leaves it unset, so it cannot re-enable an admin-disabled user.
	in.Active = nil
	if err := patchUser(&in, ops(t, `{"Operations": [{"op": "replace", "path": "displayName", "value": "A"}]}`)); err != nil || in.Active != nil {
		t.Fatalf("displayName PATCH set active: %+v, %v", in, err)
	}
	for _, js := range []string{
		`{"Operations": [{"op": "replace", "path": "active", "value": "maybe"}]}`,
		`{"Operations": [{"op": "replace", "path": "displayName", "value": 7}]}`,
		`{"Operations": [{"op": "remove", "path": "userName"}]}`,
	} {
		if err := patchUser(&in, ops(t, js)); err == nil {
			t.Errorf("patchUser(%s) succeeded", js)
		}
	}
}

func TestPatchGroup(t *testing.T) {
	for _, tc := range []struct {
		name, js string
		want     iam.SCIMGroupChange
	}{
		{name: "entra add", js: `{"Operations": [{"op": "Add", "path": "members", "value": [{"value": "1"}, {"value": "2"}]}]}`,
			want: iam.SCIMGroupChange{Add: []int64{1, 2}}},
		{name: "entra remove", js: `{"Operations": [{"op": "Remove", "path": "members", "value": [{"value": "1"}]}]}`,
			want: iam.SCIMGroupChange{Remove: []int64{1}}},
		{name: "filtered remove", js: `{"Operations": [{"op": "remove", "path": "members[value eq \"3\"]"}]}`,
			want: iam.SCIMGroupChange{Remove: []int64{3}}},
		{name: "remove all", js: `{"Operations": [{"op": "remove", "path": "members"}]}`,
			want: iam.SCIMGroupChange{Replace: &[]int64{}}},
		{name: "later wins", js: `{"Operations": [
			{"op": "add", "path": "members", "value": [{"value": "1"}]},
			{"op": "remove", "path": "members", "value": [{"value": "1"}]},
			{"op": "add", "path": "members", "value": [{"value": "2"}]}]}`,
			want: iam.SCIMGroupChange{Add: []int64{2}, Remove: []int64{1}}},
		{name: "replace then edit", js: `{"Operations": [
			{"op": "replace", "path": "members", "value": [{"value": "1"}, {"value": "2"}]},
			{"op": "remove", "path": "members", "value": [{"value": "1"}]},
			{"op": "add", "path": "members", "value": [{"value": "3"}]}]}`,
			want: iam.SCIMGroupChange{Replace: &[]int64{2, 3}}},
		{name: "okta rename", js: `{"Operations": [{"op": "replace", "value": {"id": "9", "displayName": "Data"}}]}`,
			want: iam.SCIMGroupChange{DisplayName: ptr("Data")}},
		{name: "single member object", js: `{"Operations": [{"op": "add", "path": "members", "value": {"value": "4"}}]}`,
			want: iam.SCIMGroupChange{Add: []int64{4}}},
	} {
		got, err := patchGroup(ops(t, tc.js))
		if err != nil || !reflect.DeepEqual(got, tc.want) {
			t.Errorf("%s: patchGroup = %+v, %v; want %+v", tc.name, got, err, tc.want)
		}
	}
	for _, js := range []string{
		`{"Operations": [{"op": "add", "path": "members[value eq \"3\"]"}]}`,
		`{"Operations": [{"op": "remove", "path": "displayName"}]}`,
		`{"Operations": [{"op": "add", "path": "members", "value": [{"value": "x"}]}]}`,
		`{"Operations": [{"op": "add", "path": "owners", "value": []}]}`,
	} {
		if _, err := patchGroup(ops(t, js)); err == nil {
			t.Errorf("patchGroup(%s) succeeded", js)
		}
	}
}

func ptr[T any](v T) *T { return &v }
