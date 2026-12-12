// SPDX-License-Identifier: Apache-2.0

package ldapauth_test

import (
	"context"
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/ldapauth"
	"github.com/infinitedepo/stashyard/internal/ldapauth/ldaptest"
)

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    ldapauth.Config
		want string
	}{
		{"disabled", ldapauth.Config{}, ""},
		{"ok", ldapauth.Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=example,dc=org"}, ""},
		{"scheme", ldapauth.Config{URL: "https://ldap.example.org", UserBaseDN: "dc=example,dc=org"}, "ldap:// or ldaps://"},
		{"no base", ldapauth.Config{URL: "ldaps://ldap.example.org"}, "userBaseDN"},
		{"starttls on ldaps", ldapauth.Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=x", StartTLS: true}, "startTLS"},
		{"filter", ldapauth.Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=x", UserFilter: "(uid=alice)"}, "{username}"},
		{"cleartext", ldapauth.Config{URL: "ldap://ldap.example.org", UserBaseDN: "dc=x"}, "clear text"},
		{"starttls", ldapauth.Config{URL: "ldap://ldap.example.org", UserBaseDN: "dc=x", StartTLS: true}, ""},
		{"allow insecure", ldapauth.Config{URL: "ldap://ldap.example.org", UserBaseDN: "dc=x", AllowInsecure: true}, ""},
		{"group base", ldapauth.Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=x", GroupBaseDN: "not a dn"}, "groupBaseDN"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.Validate()
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
	if _, err := ldapauth.New(ldapauth.Config{URL: "ldaps://ldap.example.org", UserBaseDN: "dc=x", CAFile: "/nonexistent"}); err == nil {
		t.Error("New accepted a missing CA file")
	}
}

func TestAuthenticate(t *testing.T) {
	f := ldaptest.New(t)
	d, err := ldapauth.New(f.Config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()

	id, err := d.Authenticate(ctx, "Alice", ldaptest.Password)
	if err != nil {
		t.Fatal(err)
	}
	if id.Source != "ldap" || id.Username != "alice" || id.DisplayName != "Alice Example" || id.Email != "alice@example.org" {
		t.Errorf("identity = %+v", id)
	}
	if len(id.ExternalID) != 36 { // entryUUID
		t.Errorf("external id = %q, want the entryUUID", id.ExternalID)
	}
	groupDN := "cn=developers," + strings.ToLower(f.GroupsDN)
	for _, g := range []string{"developers", "readers", groupDN} {
		if !slices.Contains(id.Groups, g) {
			t.Errorf("groups %v lack %q", id.Groups, g)
		}
	}
	if slices.Contains(id.Groups, "admins") {
		t.Errorf("groups %v include another user's group", id.Groups)
	}

	for name, creds := range map[string][2]string{
		"wrong password": {"alice", "wrong-password"},
		"empty password": {"alice", ""},
		"unknown user":   {"nobody", ldaptest.Password},
		"ambiguous user": {"twin", ldaptest.Password},
		"filter escape":  {"*", ldaptest.Password},
	} {
		if _, err := d.Authenticate(ctx, creds[0], creds[1]); !errors.Is(err, iam.ErrBadPassword) {
			t.Errorf("%s: err = %v, want a bad password", name, err)
		}
	}

	// A user without groups, and the memberOf style read from the user entry instead of a group search.
	c := f.Config
	c.GroupBaseDN = ""
	c.MemberOfAttribute = "description" // any multi-valued attribute: alice has none
	d2, err := ldapauth.New(c)
	if err != nil {
		t.Fatal(err)
	}
	if id, err := d2.Authenticate(ctx, "alice", ldaptest.Password); err != nil || len(id.Groups) != 0 {
		t.Errorf("without a group search: %v, %v", id.Groups, err)
	}

	// memberOf (OpenLDAP's overlay keeps it for groupOfUniqueNames): a group under groupBaseDN maps by DN and by
	// name, a same-named group elsewhere in the directory by its DN only.
	c = f.Config
	c.GroupFilter = "(member={dn})" // only developers from the search, so the rest comes from memberOf
	c.MemberOfAttribute = "memberOf"
	d5, err := ldapauth.New(c)
	if err != nil {
		t.Fatal(err)
	}
	id, err = d5.Authenticate(ctx, "alice", ldaptest.Password)
	if err != nil {
		t.Fatal(err)
	}
	outside := "cn=stashyard-admins," + strings.ToLower(f.OtherDN)
	for _, g := range []string{"readers", "cn=readers," + strings.ToLower(f.GroupsDN), outside} {
		if !slices.Contains(id.Groups, g) {
			t.Errorf("memberOf groups %v lack %q", id.Groups, g)
		}
	}
	if slices.Contains(id.Groups, "stashyard-admins") {
		t.Errorf("memberOf groups %v map a group outside groupBaseDN by its bare name", id.Groups)
	}

	// The service account must be able to bind: a wrong one is an error, not a bad user password.
	c = f.Config
	c.BindPassword = "wrong"
	d3, _ := ldapauth.New(c)
	if _, err := d3.Authenticate(ctx, "alice", ldaptest.Password); err == nil || errors.Is(err, iam.ErrBadPassword) {
		t.Errorf("wrong service account password: %v", err)
	}

	// An unreachable directory fails within the timeout.
	c = f.Config
	c.URL, c.Timeout = "ldap://127.0.0.1:1", time.Second
	d4, _ := ldapauth.New(c)
	if _, err := d4.Authenticate(ctx, "alice", ldaptest.Password); err == nil || errors.Is(err, iam.ErrBadPassword) {
		t.Errorf("unreachable directory: %v", err)
	}
}

func TestCheck(t *testing.T) {
	f := ldaptest.New(t)
	d, err := ldapauth.New(f.Config)
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	alice, err := d.Authenticate(ctx, "alice", ldaptest.Password)
	if err != nil {
		t.Fatal(err)
	}
	carol, err := d.Authenticate(ctx, "carol", ldaptest.Password)
	if err != nil {
		t.Fatal(err)
	}
	accounts := []ldapauth.Account{
		{Username: "alice", ExternalID: alice.ExternalID},
		{Username: "carol", ExternalID: carol.ExternalID},
		{Username: "alice", ExternalID: "another-id"}, // a former alice whose name was reused
		{Username: "nobody", ExternalID: "x"},
		{Username: "twin", ExternalID: "x"},
		{Username: "*", ExternalID: "x"}, // escaped, so no match rather than everyone
	}
	got, err := d.Check(ctx, accounts)
	if err != nil {
		t.Fatal(err)
	}
	want := []ldapauth.Status{ldapauth.Active, ldapauth.Active, ldapauth.Gone, ldapauth.Gone, ldapauth.Unknown, ldapauth.Gone}
	if !slices.Equal(got, want) {
		t.Errorf("statuses = %v, want %v", got, want)
	}

	f.Delete(t, "carol")
	if got, err := d.Check(ctx, accounts[:2]); err != nil || !slices.Equal(got, []ldapauth.Status{ldapauth.Active, ldapauth.Gone}) {
		t.Errorf("after deleting carol: %v, %v", got, err)
	}

	// Errors never read as gone users.
	c := f.Config
	c.BindPassword = "wrong"
	d2, _ := ldapauth.New(c)
	if got, err := d2.Check(ctx, accounts[:1]); err == nil {
		t.Errorf("wrong service account password: %v", got)
	}
	c = f.Config
	c.UserBaseDN = "ou=missing," + f.Base
	d3, _ := ldapauth.New(c)
	if got, err := d3.Check(ctx, accounts[:1]); err == nil {
		t.Errorf("a missing userBaseDN must be an error, not every user gone: %v", got)
	}
}
