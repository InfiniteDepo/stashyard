// SPDX-License-Identifier: Apache-2.0

package ldapauth

import (
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestAppendGroup(t *testing.T) {
	got := appendGroup(nil, "cn=ops,dc=example,dc=org", "operations")
	if want := []string{"cn=ops,dc=example,dc=org", "operations"}; !slices.Equal(got, want) {
		t.Errorf("group search = %v, want %v", got, want)
	}
}

func TestAppendMemberOf(t *testing.T) {
	d, err := New(Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=example,dc=org", GroupBaseDN: "OU=Groups,DC=example,DC=org"})
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range []struct {
		dn   string
		want []string
	}{
		// Under groupBaseDN (compared case-insensitively): the name comes from the first RDN.
		{"CN=Developers,OU=Groups,DC=example,DC=org", []string{"cn=developers,ou=groups,dc=example,dc=org", "Developers"}},
		{"cn=ops,ou=team,ou=groups,dc=example,dc=org", []string{"cn=ops,ou=team,ou=groups,dc=example,dc=org", "ops"}},
		// Elsewhere, including a lookalike OU and groupBaseDN itself: the DN only.
		{"cn=stashyard-admins,ou=other,dc=example,dc=org", []string{"cn=stashyard-admins,ou=other,dc=example,dc=org"}},
		{"cn=x,ou=groups,dc=example,dc=org,dc=evil", []string{"cn=x,ou=groups,dc=example,dc=org,dc=evil"}},
		{"ou=groups,dc=example,dc=org", []string{"ou=groups,dc=example,dc=org"}},
		{"not a dn", []string{"not a dn"}},
		{"", nil},
	} {
		if got := d.appendMemberOf(nil, c.dn); !slices.Equal(got, c.want) {
			t.Errorf("%q = %v, want %v", c.dn, got, c.want)
		}
	}

	// Without groupBaseDN no memberOf value maps by name.
	d, _ = New(Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=example,dc=org"})
	if got := d.appendMemberOf(nil, "cn=developers,ou=groups,dc=example,dc=org"); len(got) != 1 {
		t.Errorf("without groupBaseDN = %v", got)
	}
}

func TestAttrString(t *testing.T) {
	e := ldap.NewEntry("cn=x", nil)
	e.Attributes = []*ldap.EntryAttribute{
		{Name: "entryUUID", Values: []string{"7d7c1c0e-1111-4222-8333-444455556666"}, ByteValues: [][]byte{[]byte("7d7c1c0e-1111-4222-8333-444455556666")}},
		{Name: "objectGUID", ByteValues: [][]byte{{0xff, 0x00, 0x10}}},
	}
	if got := attrString(e, "entryUUID"); got != "7d7c1c0e-1111-4222-8333-444455556666" {
		t.Errorf("text = %q", got)
	}
	if got := attrString(e, "objectGUID"); got != "ff0010" {
		t.Errorf("binary = %q, want hex", got)
	}
	if got := attrString(e, "missing"); got != "" {
		t.Errorf("missing = %q", got)
	}
}
