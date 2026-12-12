// SPDX-License-Identifier: Apache-2.0

package ldapauth

import (
	"slices"
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestAppendGroup(t *testing.T) {
	// memberOf values carry only the DN: the name comes from its first RDN.
	got := appendGroup(nil, "CN=Developers,OU=Groups,DC=example,DC=org", "")
	if want := []string{"cn=developers,ou=groups,dc=example,dc=org", "Developers"}; !slices.Equal(got, want) {
		t.Errorf("memberOf = %v, want %v", got, want)
	}
	got = appendGroup(nil, "cn=ops,dc=example,dc=org", "operations")
	if want := []string{"cn=ops,dc=example,dc=org", "operations"}; !slices.Equal(got, want) {
		t.Errorf("group search = %v, want %v", got, want)
	}
	if got := appendGroup(nil, "not a dn", ""); !slices.Equal(got, []string{"not a dn"}) {
		t.Errorf("unparsable DN = %v", got)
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
