// SPDX-License-Identifier: Apache-2.0

package ldapauth

import (
	"testing"

	ber "github.com/go-asn1-ber/asn1-ber"
	"github.com/go-ldap/ldap/v3"
)

// nodes counts the parts of a compiled filter.
func nodes(p *ber.Packet) int {
	n := 1
	for _, c := range p.Children {
		n += nodes(c)
	}
	return n
}

// shape compiles a filter and returns its size, failing the test if it does not compile.
func shape(t *testing.T, filter string) int {
	t.Helper()
	p, err := ldap.CompileFilter(filter)
	if err != nil {
		t.Fatalf("filter %q does not compile: %v", filter, err)
	}
	return nodes(p)
}

// FuzzFilters checks that no sign-in name or DN can change the structure of the configured filters: the filled
// filter always compiles, to as many parts as the template filled with a plain value. It also runs the memberOf
// name parser on arbitrary DNs.
func FuzzFilters(f *testing.F) {
	for _, s := range []string{"alice", "*", "a)(uid=*", `\2a`, "x\x00y", "(|(objectClass=*))", "cn=a,dc=example,dc=org", "ü"} {
		f.Add(s, s)
	}
	var dirs []*Directory
	for _, c := range []Config{
		{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=example,dc=org", GroupBaseDN: "ou=groups,dc=example,dc=org"},
		{URL: "ldap://ldap.example.org", StartTLS: true, UserBaseDN: "dc=example,dc=org",
			UserFilter: "(&(objectClass=user)(sAMAccountName={username}))", GroupFilter: "(member:1.2.840.113556.1.4.1941:={dn})"},
	} {
		d, err := New(c)
		if err != nil {
			f.Fatal(err)
		}
		dirs = append(dirs, d)
	}
	f.Fuzz(func(t *testing.T, username, dn string) {
		for _, d := range dirs {
			if got, want := shape(t, d.userFilter(username)), shape(t, d.userFilter("x")); got != want {
				t.Fatalf("user filter for %q has %d parts, want %d", username, got, want)
			}
			if got, want := shape(t, d.groupFilter(dn, username)), shape(t, d.groupFilter("x", "x")); got != want {
				t.Fatalf("group filter for %q, %q has %d parts, want %d", dn, username, got, want)
			}
		}
		if got := dirs[0].appendMemberOf(nil, dn); len(got) > 2 || (dn != "" && len(got) == 0) {
			t.Fatalf("memberOf %q = %v", dn, got)
		}
	})
}
