// SPDX-License-Identifier: Apache-2.0

package ldapauth

import (
	"testing"

	"github.com/go-ldap/ldap/v3"
)

func TestStatus(t *testing.T) {
	d, err := New(Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=example,dc=org", IDAttribute: "objectGUID"})
	if err != nil {
		t.Fatal(err)
	}
	entry := func(uac string) *ldap.Entry {
		e := ldap.NewEntry("CN=Alice,OU=People,DC=example,DC=org", nil)
		e.Attributes = []*ldap.EntryAttribute{{Name: "objectGUID", ByteValues: [][]byte{{0xff, 0x02}}}}
		if uac != "" {
			e.Attributes = append(e.Attributes, &ldap.EntryAttribute{Name: "userAccountControl", Values: []string{uac}})
		}
		return e
	}
	for _, c := range []struct {
		uac, id string
		want    Status
	}{
		{"", "ff02", Active},        // OpenLDAP: no userAccountControl
		{"512", "ff02", Active},     // AD NORMAL_ACCOUNT
		{"514", "ff02", Disabled},   // NORMAL_ACCOUNT | ACCOUNTDISABLE
		{"66050", "ff02", Disabled}, // and DONT_EXPIRE_PASSWORD
		{"junk", "ff02", Active},
		{"512", "ffff", Gone}, // the name now belongs to someone else
	} {
		if got := d.status(entry(c.uac), c.id); got != c.want {
			t.Errorf("userAccountControl %q, id %q = %v, want %v", c.uac, c.id, got, c.want)
		}
	}

	// Without the ID attribute the DN is the id.
	e := ldap.NewEntry("CN=Bob,DC=example,DC=org", nil)
	if got := d.status(e, "dn:cn=bob,dc=example,dc=org"); got != Active {
		t.Errorf("by DN = %v", got)
	}
}
