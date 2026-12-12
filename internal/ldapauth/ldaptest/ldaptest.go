// SPDX-License-Identifier: Apache-2.0

// Package ldaptest seeds a test LDAP directory (OpenLDAP in a container, test/services/up.sh) for integration
// tests. Tests skip when STASHYARD_TEST_LDAP_URL is not set.
package ldaptest

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"os"
	"testing"

	"github.com/go-ldap/ldap/v3"

	"github.com/infinitedepo/stashyard/internal/ldapauth"
)

// Password is the password of every seeded user (a dummy value for a throwaway test directory).
const Password = "correct-horse-battery-staple"

// Fixture is a seeded subtree: users alice (in groups developers and readers), bob (in admins), carol (in no
// group) and two users named twin (who share a uid in different OUs, so a search for "twin" is ambiguous).
// Outside the groups OU, ou=other holds a group named stashyard-admins with alice as a member, which must not
// map by its bare name.
type Fixture struct {
	// Config points at the subtree with the default OpenLDAP filters, bound as the directory admin. It sets
	// AllowInsecure, since the test directory is plain ldap://.
	Config ldapauth.Config
	// Base is the subtree's DN; GroupsDN holds the groups; OtherDN holds the second twin and stashyard-admins.
	Base, GroupsDN, OtherDN string

	url, adminDN, adminPW string
}

// Delete removes a seeded user from ou=people, as an administrator removing them from the directory would.
func (f Fixture) Delete(t testing.TB, uid string) {
	t.Helper()
	conn, err := ldap.DialURL(f.url)
	if err != nil {
		t.Fatalf("connect to the test directory: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Bind(f.adminDN, f.adminPW); err != nil {
		t.Fatalf("bind to the test directory: %v", err)
	}
	if err := conn.Del(ldap.NewDelRequest("uid="+uid+",ou=people,"+f.Base, nil)); err != nil {
		t.Fatalf("delete %s: %v", uid, err)
	}
}

// New seeds a fresh subtree under STASHYARD_TEST_LDAP_BASE_DN and removes it when the test ends.
func New(t testing.TB) Fixture {
	t.Helper()
	url := os.Getenv("STASHYARD_TEST_LDAP_URL")
	if url == "" {
		t.Skip("STASHYARD_TEST_LDAP_URL not set (see test/services/up.sh)")
	}
	adminDN, adminPW := os.Getenv("STASHYARD_TEST_LDAP_ADMIN_DN"), os.Getenv("STASHYARD_TEST_LDAP_ADMIN_PASSWORD")
	root := os.Getenv("STASHYARD_TEST_LDAP_BASE_DN")
	conn, err := ldap.DialURL(url)
	if err != nil {
		t.Fatalf("connect to the test directory: %v", err)
	}
	defer func() { _ = conn.Close() }()
	if err := conn.Bind(adminDN, adminPW); err != nil {
		t.Fatalf("bind to the test directory: %v", err)
	}

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	base := fmt.Sprintf("ou=test-%s,%s", hex.EncodeToString(b), root)
	people, other, groups := "ou=people,"+base, "ou=other,"+base, "ou=groups,"+base
	var added []string
	add := func(dn string, attrs map[string][]string) {
		t.Helper()
		req := ldap.NewAddRequest(dn, nil)
		for k, v := range attrs {
			req.Attribute(k, v)
		}
		if err := conn.Add(req); err != nil {
			t.Fatalf("add %s: %v", dn, err)
		}
		added = append(added, dn)
	}
	ou := func(dn, name string) {
		add(dn, map[string][]string{"objectClass": {"organizationalUnit"}, "ou": {name}})
	}
	person := func(parent, uid, cn, mail string) string {
		dn := "uid=" + uid + "," + parent
		attrs := map[string][]string{
			"objectClass": {"inetOrgPerson"}, "uid": {uid}, "cn": {cn}, "sn": {cn}, "userPassword": {Password},
		}
		if mail != "" {
			attrs["mail"] = []string{mail}
		}
		add(dn, attrs)
		return dn
	}
	ou(base, "test")
	ou(people, "people")
	ou(other, "other")
	ou(groups, "groups")
	alice := person(people, "alice", "Alice Example", "alice@example.org")
	bob := person(people, "bob", "Bob Example", "")
	person(people, "carol", "Carol Example", "carol@example.org")
	person(people, "twin", "Twin One", "")
	person(other, "twin", "Twin Two", "")
	add("cn=developers,"+groups, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"developers"}, "member": {alice}})
	add("cn=readers,"+groups, map[string][]string{"objectClass": {"groupOfUniqueNames"}, "cn": {"readers"}, "uniqueMember": {alice}})
	add("cn=admins,"+groups, map[string][]string{"objectClass": {"groupOfNames"}, "cn": {"admins"}, "member": {bob}})
	add("cn=stashyard-admins,"+other, map[string][]string{
		"objectClass": {"groupOfUniqueNames"}, "cn": {"stashyard-admins"}, "uniqueMember": {alice},
	})

	t.Cleanup(func() {
		conn, err := ldap.DialURL(url)
		if err != nil {
			return
		}
		defer func() { _ = conn.Close() }()
		if conn.Bind(adminDN, adminPW) != nil {
			return
		}
		for i := len(added) - 1; i >= 0; i-- {
			_ = conn.Del(ldap.NewDelRequest(added[i], nil)) // a user a test deleted is already gone
		}
	})
	return Fixture{
		Base:     base,
		GroupsDN: groups,
		OtherDN:  other,
		Config: ldapauth.Config{
			URL: url, AllowInsecure: true, BindDN: adminDN, BindPassword: adminPW, UserBaseDN: base, GroupBaseDN: groups,
		},
		url: url, adminDN: adminDN, adminPW: adminPW,
	}
}
