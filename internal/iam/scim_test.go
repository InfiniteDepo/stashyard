// SPDX-License-Identifier: Apache-2.0

package iam_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/iam"
)

var entra = iam.SCIMScope{Provider: "entra", Source: "saml:entra"}

func ptr[T any](v T) *T { return &v }

func scimStatus(err error) (int, string) {
	var se *iam.SCIMError
	if errors.As(err, &se) {
		return se.Status, se.Type
	}
	return 0, ""
}

// keyWorks reports whether an API key secret still authenticates (ResolveToken; the owner's disabled flag is
// checked by package auth).
func keyWorks(t *testing.T, s *iam.Store, secret string) bool {
	t.Helper()
	_, _, err := s.ResolveToken(context.Background(), secret)
	if err != nil && !errors.Is(err, iam.ErrNotFound) {
		t.Fatal(err)
	}
	return err == nil
}

// TestUsernameRule: usernames may be email addresses with '+', up to 256 characters, for every kind of user.
func TestUsernameRule(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	long := strings.Repeat("a", 240) + "@example.com" // 252
	for _, name := range []string{"Alex+Builds@Example.com", long, "o'neil", strings.Repeat("b", 257), "+lead"} {
		_, err := s.CreateUser(ctx, iam.NewUser{Username: name})
		valid := name == "Alex+Builds@Example.com" || name == long
		if (err == nil) != valid {
			t.Errorf("create %q: %v, valid %v", name, err, valid)
		}
	}
	if u, err := s.GetUser(ctx, "alex+builds@example.com"); err != nil || u.Username != "alex+builds@example.com" {
		t.Errorf("lowercased email username: %v %v", u, err)
	}
}

// TestSCIMUserLifecycle: create, find by filter, deactivate (user and keys disabled at once, reversibly),
// reactivate, delete (keys revoked, row kept, hidden from SCIM) and restore by a later POST.
func TestSCIMUserLifecycle(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "Ada.Lovelace+ops@Example.com", ExternalID: "e-1",
		DisplayName: "Ada", Email: "ada@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	u := res.User
	if !res.Created || u.Username != "ada.lovelace+ops@example.com" || u.Source != "saml:entra" || u.Subject != "" ||
		u.Disabled || u.SCIM == nil || u.SCIM.UserName != "Ada.Lovelace+ops@Example.com" || u.SCIM.ExternalID != "e-1" {
		t.Fatalf("created %+v %+v", res, u.SCIM)
	}
	if _, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "ADA.LOVELACE+OPS@example.com"}); err == nil {
		t.Error("a second POST of the same userName (other case) succeeded")
	} else if st, typ := scimStatus(err); st != http.StatusConflict || typ != "uniqueness" {
		t.Errorf("second POST: %d %s %v", st, typ, err)
	}
	for _, c := range []iam.SCIMCond{{Attr: "username", Value: "ADA.lovelace+OPS@example.com"}, {Attr: "externalid", Value: "e-1"}} {
		got, total, err := s.SCIMListUsers(ctx, entra, []iam.SCIMCond{c}, 1, 10)
		if err != nil || total != 1 || len(got) != 1 || got[0].ID != u.ID {
			t.Errorf("filter %v: %d %v %v", c, total, got, err)
		}
	}
	// Another provider sees nothing of entra's users.
	okta := iam.SCIMScope{Provider: "okta", Source: "oidc:okta"}
	if _, err := s.SCIMGetUser(ctx, okta, u.ID); err == nil {
		t.Error("another provider's token reads the user")
	}
	if got, total, _ := s.SCIMListUsers(ctx, okta, nil, 1, 10); total != 0 || len(got) != 0 {
		t.Errorf("another provider lists %d users", total)
	}

	secret, _, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "ci"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	session, _, err := s.CreateSession(ctx, u.ID, time.Hour, "192.0.2.1", "test")
	if err != nil {
		t.Fatal(err)
	}
	in := iam.SCIMUser{UserName: u.SCIM.UserName, ExternalID: "e-1", DisplayName: "Ada", Active: ptr(false)}
	res, err = s.SCIMReplaceUser(ctx, entra, u.ID, in)
	if err != nil {
		t.Fatal(err)
	}
	if !res.Disabled || res.KeysDisabled != 1 || !res.User.Disabled || res.User.SCIM.DisabledAt == nil {
		t.Fatalf("deactivate: %+v", res)
	}
	if keyWorks(t, s, secret) {
		t.Error("the key works after active=false")
	}
	if _, err := s.ResolveSession(ctx, session); err == nil {
		t.Error("the session survived active=false")
	}
	// An admin listing still shows the key, disabled.
	toks, _ := s.ListTokens(ctx, iam.TokenFilter{UserID: u.ID})
	if len(toks) != 1 || toks[0].DisabledAt == nil {
		t.Errorf("disabled key listed as %+v", toks)
	}
	in.Active = ptr(true)
	if res, err = s.SCIMReplaceUser(ctx, entra, u.ID, in); err != nil || !res.Enabled || res.KeysEnabled != 1 {
		t.Fatalf("reactivate: %+v %v", res, err)
	}
	if !keyWorks(t, s, secret) {
		t.Error("the key does not work again after active=true")
	}

	if res, err = s.SCIMDeleteUser(ctx, entra, u.ID); err != nil || res.KeysRevoked != 1 || !res.Disabled {
		t.Fatalf("delete: %+v %v", res, err)
	}
	if keyWorks(t, s, secret) {
		t.Error("the key works after DELETE")
	}
	kept, err := s.GetUser(ctx, u.Username)
	if err != nil || !kept.Disabled || kept.SCIM.DeletedAt == nil {
		t.Fatalf("after delete the row is %+v %v", kept, err)
	}
	if _, err := s.SCIMGetUser(ctx, entra, u.ID); err == nil {
		t.Error("SCIM still sees the deleted user")
	}
	res, err = s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "ada.lovelace+ops@example.com"})
	if err != nil || !res.Restored || res.User.ID != u.ID || res.User.Disabled {
		t.Fatalf("restore: %+v %v", res, err)
	}
	if keyWorks(t, s, secret) {
		t.Error("restoring brought a revoked key back")
	}
}

// TestSCIMAdoptsAndBinds: a SCIM POST adopts the provider's user who signed in before (matched case-insensitively
// by name id), and a user SCIM created is bound at their first sign-in by the SCIM userName key, not duplicated.
func TestSCIMAdoptsAndBinds(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	signed, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "Grace@Example.com",
		Username: "grace@example.com", UserNameKey: "Grace@Example.com"})
	if err != nil {
		t.Fatal(err)
	}
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "grace@EXAMPLE.com"})
	if err != nil || !res.Adopted || res.User.ID != signed.ID {
		t.Fatalf("adopt: %+v %v", res, err)
	}

	created, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "Linus@Example.com", DisplayName: "Linus"})
	if err != nil {
		t.Fatal(err)
	}
	u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "linus@example.com",
		Username: "linus@example.com", UserNameKey: "LINUS@example.com"})
	if err != nil || u.ID != created.User.ID || u.Subject != "linus@example.com" {
		t.Fatalf("first sign-in: %+v %v, want user %d", u, err, created.User.ID)
	}
	again, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "linus@example.com",
		Username: "linus@example.com", UserNameKey: "linus@example.com"})
	if err != nil || again.ID != u.ID {
		t.Fatalf("second sign-in: %+v %v", again, err)
	}
	// Another provider's sign-in with the same name is someone else, and cannot take the name.
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:okta", ExternalID: "sub-9",
		Username: "linus@example.com", UserNameKey: "linus@example.com"}); err == nil {
		t.Error("another provider's user took the username")
	}
	// A user who signed in with OIDC before is adopted by an externalId equal to their subject, whatever the userName.
	okta := iam.SCIMScope{Provider: "okta", Source: "oidc:okta"}
	pat, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:okta", ExternalID: "00u1AbC", Username: "pat"})
	if err != nil {
		t.Fatal(err)
	}
	if res, err := s.SCIMCreateUser(ctx, okta, iam.SCIMUser{UserName: "pat.smith@example.com", ExternalID: "00u1AbC"}); err != nil ||
		!res.Adopted || res.User.ID != pat.ID {
		t.Fatalf("adopt by externalId: %+v %v", res, err)
	}
	// A user disabled by SCIM before their first sign-in is bound but stays disabled.
	off, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "off@example.com", Active: ptr(false)})
	if err != nil || !off.User.Disabled {
		t.Fatalf("create inactive: %+v %v", off, err)
	}
	if u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "off@example.com",
		Username: "off@example.com", UserNameKey: "off@example.com"}); err != nil || u.ID != off.User.ID || !u.Disabled {
		t.Errorf("sign-in of an inactive user: %+v %v", u, err)
	}
}

// TestSCIMMergesIntoExistingUser: SCIM created a second account for someone who already had one (its userName did
// not match the name Stashyard knew them by). Their next sign-in merges it into their account: memberships and keys
// move over, the SCIM id keeps working and names their account, SCIM's disable carries over, and the merge is
// audited. A provider has at most one live SCIM user per name.
func TestSCIMMergesIntoExistingUser(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	var audits []string
	s.OnAudit(func(_ context.Context, _ pgx.Tx, action, target string, details map[string]any) error {
		audits = append(audits, action+" "+target+" "+details["merged"].(string))
		return nil
	})
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	real, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-1", Username: "jdoe"})
	if err != nil {
		t.Fatal(err)
	}
	ghost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "john.doe@example.com", ExternalID: "obj-1"})
	if err != nil || !ghost.Created {
		t.Fatalf("create: %+v %v", ghost, err)
	}
	g, err := s.SCIMCreateGroup(ctx, corp, "Devs", "", []int64{ghost.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, "INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local}')",
		g.Group.ID, real.ID); err != nil {
		t.Fatal(err)
	}
	key, _, err := s.CreateToken(ctx, ghost.User.ID, iam.NewToken{Name: "ci"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}

	u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-1", Username: "jdoe",
		SubjectIDs: []string{"pairwise-1", "obj-1"}})
	if err != nil || u.ID != real.ID || u.SCIM == nil || u.SCIM.Provider != "corp" {
		t.Fatalf("sign-in: %+v %v", u, err)
	}
	if _, err := s.GetUserByID(ctx, ghost.User.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("the provisioned account is still there: %v", err)
	}
	if got, err := s.SCIMGetUser(ctx, corp, ghost.User.ID); err != nil || got.ID != real.ID {
		t.Errorf("the old SCIM id: %+v %v", got, err)
	}
	if got, total, err := s.SCIMListUsers(ctx, corp, []iam.SCIMCond{{Attr: "id", Value: strconv.FormatInt(ghost.User.ID, 10)}},
		1, 10); err != nil || total != 1 || got[0].ID != real.ID {
		t.Errorf("filter by the old SCIM id: %v %d %v", got, total, err)
	}
	if id, err := s.ResolveSCIMUserID(ctx, ghost.User.ID); err != nil || id != real.ID {
		t.Errorf("resolve the old SCIM id: %d %v", id, err)
	}
	if members, err := s.SCIMGetGroup(ctx, corp, g.Group.ID, true); err != nil || len(members.Members) != 1 ||
		members.Members[0].ID != real.ID {
		t.Errorf("SCIM members after the merge: %+v %v", members, err)
	}
	var sources []string
	if err := s.Pool().QueryRow(ctx, "SELECT sources FROM group_members WHERE group_id = $1 AND user_id = $2",
		g.Group.ID, real.ID).Scan(&sources); err != nil || !slices.Equal(sources, []string{"local", "scim:corp"}) {
		t.Errorf("membership sources: %v %v", sources, err)
	}
	if _, owner, err := s.ResolveToken(ctx, key); err != nil || owner.ID != real.ID {
		t.Errorf("the provisioned account's key: %+v %v", owner, err)
	}
	if !slices.Equal(audits, []string{"scim.user.merge jdoe john.doe@example.com"}) {
		t.Errorf("audits = %v", audits)
	}
	// SCIM changes made through the old id reach the merged account; a later sign-in merges nothing more.
	if r, err := s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: "john.doe@example.com",
		ExternalID: "obj-1", Active: ptr(false)}); err != nil || r.User.ID != real.ID || !r.User.Disabled {
		t.Fatalf("deactivate by the old id: %+v %v", r, err)
	}
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-1",
		Username: "jdoe", SubjectIDs: []string{"pairwise-1", "obj-1"}}); err != nil || len(audits) != 1 {
		t.Errorf("second sign-in: %v, audits %v", err, audits)
	}

	// Subject ids are compared exactly: an OIDC sub is case-sensitive.
	ann, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "Pairwise-2", Username: "ann"})
	if err != nil {
		t.Fatal(err)
	}
	annGhost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "ann.x@example.com", ExternalID: "pairwise-2"})
	if err != nil || !annGhost.Created {
		t.Fatalf("create: %+v %v", annGhost, err)
	}
	if u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "Pairwise-2", Username: "ann",
		SubjectIDs: []string{"Pairwise-2"}}); err != nil || u.ID != ann.ID || u.SCIM != nil {
		t.Errorf("merged by a sub of another case: %+v %v", u, err)
	}
	// An admin is never merged into: the provisioned user stays, and the refusal is audited.
	boss, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-3", Username: "boss"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateUser(ctx, "boss", iam.UserPatch{Admin: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	bossGhost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "boss.x@example.com", ExternalID: "obj-3"})
	if err != nil || !bossGhost.Created {
		t.Fatalf("create: %+v %v", bossGhost, err)
	}
	if u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-3", Username: "boss",
		SubjectIDs: []string{"pairwise-3", "obj-3"}}); err != nil || u.ID != boss.ID || u.SCIM != nil {
		t.Errorf("merge into an admin: %+v %v", u, err)
	}
	if _, err := s.GetUserByID(ctx, bossGhost.User.ID); err != nil {
		t.Errorf("the provisioned user merged into an admin is gone: %v", err)
	}
	if audits[len(audits)-1] != "scim.user.merge-refused boss boss.x@example.com" {
		t.Errorf("audits = %v", audits)
	}
	audits = audits[:1]

	// Found by name (the SAML NameID), a SCIM-disabled account carries its disable over.
	kay, err := s.CreateExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "opaque-9", Username: "kay"})
	if err != nil {
		t.Fatal(err)
	}
	off, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "kay@example.com", Active: ptr(false)})
	if err != nil || !off.Created {
		t.Fatalf("create: %+v %v", off, err)
	}
	u, err = s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "opaque-9", Username: "kay",
		UserNameKey: "Kay@Example.com", SubjectIDs: []string{"opaque-9"}})
	if err != nil || u.ID != kay.ID || !u.Disabled || u.SCIM == nil || u.SCIM.DisabledAt == nil {
		t.Fatalf("merge of a disabled account: %+v %v", u, err)
	}

	// Two live SCIM users of a provider never share a name.
	other, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "lou@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, "UPDATE users SET idp_user_name = 'kay@example.com' WHERE id = $1", other.User.ID); err == nil {
		t.Error("two SCIM users of a provider share a name")
	}
}

// TestSCIMDuplicateMembers: a member listed twice in a POST, PUT or PATCH, or both added and in the new list, is
// one member, not an error.
func TestSCIMDuplicateMembers(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	a, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "a@example.com"})
	b, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "b@example.com"})
	g, err := s.SCIMCreateGroup(ctx, entra, "Twice", "", []int64{a.User.ID, a.User.ID})
	if err != nil || len(g.Members) != 1 {
		t.Fatalf("POST with a member twice: %+v %v", g, err)
	}
	ids := []int64{b.User.ID, a.User.ID, b.User.ID}
	if g, err = s.SCIMUpdateGroup(ctx, entra, g.Group.ID, iam.SCIMGroupChange{Replace: &ids,
		Add: []int64{a.User.ID, a.User.ID}}); err != nil || len(g.Members) != 2 {
		t.Fatalf("PUT with members twice: %+v %v", g, err)
	}
	if g, err = s.SCIMUpdateGroup(ctx, entra, g.Group.ID, iam.SCIMGroupChange{Remove: []int64{b.User.ID, b.User.ID}}); err != nil ||
		len(g.Members) != 1 {
		t.Fatalf("PATCH remove twice: %+v %v", g, err)
	}
}

// TestSCIMConcurrentPatches: PATCHes of different attributes of one user, at the same time, both apply: each
// patches the user as the other left them.
func TestSCIMConcurrentPatches(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "pia@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	set := func(f func(*iam.SCIMUser)) func(*iam.User) (iam.SCIMUser, error) {
		return func(u *iam.User) (iam.SCIMUser, error) {
			in := iam.SCIMUser{UserName: u.SCIM.UserName, ExternalID: u.SCIM.ExternalID, DisplayName: u.DisplayName,
				Email: u.Email}
			time.Sleep(100 * time.Millisecond) // both have read the user, if reads are not serialized
			f(&in)
			return in, nil
		}
	}
	errs := make(chan error, 2)
	go func() {
		_, err := s.SCIMPatchUser(ctx, entra, res.User.ID, set(func(in *iam.SCIMUser) { in.DisplayName = "Pia" }))
		errs <- err
	}()
	go func() {
		_, err := s.SCIMPatchUser(ctx, entra, res.User.ID, set(func(in *iam.SCIMUser) { in.Email = "pia@example.org" }))
		errs <- err
	}()
	for range 2 {
		if err := <-errs; err != nil {
			t.Fatal(err)
		}
	}
	u, err := s.GetUserByID(ctx, res.User.ID)
	if err != nil || u.DisplayName != "Pia" || u.Email != "pia@example.org" {
		t.Errorf("after two concurrent PATCHes: %q %q %v", u.DisplayName, u.Email, err)
	}
}

// TestSCIMGroupNames: displayNames that make the same group name ("Dev Ops" and "Dev-Ops", names without a-z or
// 0-9) get names with a stable suffix; only a displayName the provider already has is a conflict.
func TestSCIMGroupNames(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	names := map[string]string{}
	for _, d := range []string{"Dev Ops", "Dev-Ops", "开发", "运维"} {
		g, err := s.SCIMCreateGroup(ctx, entra, d, "", nil)
		if err != nil {
			t.Fatalf("POST %q: %v", d, err)
		}
		names[d] = g.Group.Name
	}
	if names["Dev Ops"] != "dev-ops" || !strings.HasPrefix(names["Dev-Ops"], "dev-ops-") ||
		names["开发"] != "scim-group" || !strings.HasPrefix(names["运维"], "scim-group-") || names["Dev-Ops"] == names["运维"] {
		t.Errorf("names = %v", names)
	}
	// The suffix is the same in another database: it depends on the provider and displayName only.
	s2 := newStore(t)
	if _, err := s2.CreateGroup(ctx, &iam.Group{Name: "dev-ops"}); err != nil {
		t.Fatal(err)
	}
	if g, err := s2.SCIMCreateGroup(ctx, entra, "Dev-Ops", "", nil); err != nil || g.Group.Name != names["Dev-Ops"] {
		t.Errorf("suffix in another database: %+v %v, want %s", g, err, names["Dev-Ops"])
	}
	if _, err := s.SCIMCreateGroup(ctx, entra, "dev ops", "", nil); err == nil {
		t.Error("a displayName the provider has twice")
	} else if st, _ := scimStatus(err); st != http.StatusConflict {
		t.Errorf("displayName twice: %v", err)
	}
	// A rename to a taken name gets the suffix too.
	g, err := s.SCIMCreateGroup(ctx, entra, "QA", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	if g, err = s.SCIMUpdateGroup(ctx, entra, g.Group.ID, iam.SCIMGroupChange{DisplayName: ptr("Dev/Ops")}); err != nil ||
		!strings.HasPrefix(g.Group.Name, "dev-ops-") || g.Group.Name == names["Dev-Ops"] || g.Group.Description != "Dev/Ops" {
		t.Errorf("rename: %+v %v", g, err)
	}
}

// TestSCIMLastAdmin: SCIM's active=false and DELETE of the last enabled admin are refused (400 invalidValue, a
// LastAdminError), whether the provider deactivates, deletes or creates them inactive.
func TestSCIMLastAdmin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "root@example.com"})
	if _, err := s.UpdateUser(ctx, "root@example.com", iam.UserPatch{Admin: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	refused := func(what string, err error) {
		t.Helper()
		var la *iam.LastAdminError
		if st, typ := scimStatus(err); st != http.StatusBadRequest || typ != "invalidValue" || !errors.As(err, &la) ||
			la.Username != "root@example.com" || !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("%s of the last admin: %v", what, err)
		}
	}
	_, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "root@example.com", Active: ptr(false)})
	refused("active=false", err)
	_, err = s.SCIMDeleteUser(ctx, entra, res.User.ID)
	refused("DELETE", err)
	if u, _ := s.GetUserByID(ctx, res.User.ID); u.Disabled || u.SCIM.DeletedAt != nil {
		t.Fatalf("the last admin: %+v %+v", u, u.SCIM)
	}
	// A disabled admin does not count; another enabled one does.
	mustUser(t, s, iam.NewUser{Username: "off-admin", Admin: true})
	if _, err := s.UpdateUser(ctx, "off-admin", iam.UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	_, err = s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "root@example.com", Active: ptr(false)})
	refused("active=false beside a disabled admin", err)
	mustUser(t, s, iam.NewUser{Username: "other-admin", Admin: true})
	if r, err := s.SCIMDeleteUser(ctx, entra, res.User.ID); err != nil || !r.User.Disabled {
		t.Errorf("DELETE beside another admin: %+v %v", r, err)
	}
}

// TestUpdateUserAfterSCIMDisable: an admin's change of a user's name, made while SCIM disables the user, does not
// write the user's old (enabled) state back: the patch applies to the row read under its lock.
func TestUpdateUserAfterSCIMDisable(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "ivy@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// SCIM's disable holds the row's lock while the admin's change starts.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "UPDATE users SET disabled = true, scim_disabled_at = now() WHERE id = $1", res.User.ID); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.UpdateUser(ctx, "ivy@example.com", iam.UserPatch{DisplayName: ptr("Ivy")})
		done <- err
	}()
	// Wait until the admin's change waits for the lock.
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'
			AND datname = current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the admin's change never waited for the lock")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	u, err := s.GetUserByID(ctx, res.User.ID)
	if err != nil || !u.Disabled || u.DisplayName != "Ivy" || u.SCIM.DisabledAt == nil {
		t.Errorf("after the admin's rename: disabled %v, name %q, %+v %v", u.Disabled, u.DisplayName, u.SCIM, err)
	}
}

// TestSCIMUserNameChange: a new userName changes what the user is matched and filtered by, their display name and
// email; never their username.
func TestSCIMUserNameChange(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "jo.old@example.com"})
	if err != nil || res.User.Username != "jo.old@example.com" {
		t.Fatalf("create: %+v %v", res, err)
	}
	r, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "Jo.New@example.com", DisplayName: "Jo New",
		Email: "jo.new@example.com"})
	if err != nil || r.User.Username != "jo.old@example.com" || r.User.SCIM.UserName != "Jo.New@example.com" ||
		r.User.DisplayName != "Jo New" || r.User.Email != "jo.new@example.com" {
		t.Fatalf("userName change: %+v %+v %v", r.User, r.User.SCIM, err)
	}
	got, total, err := s.SCIMListUsers(ctx, entra, []iam.SCIMCond{{Attr: "username", Value: "jo.new@EXAMPLE.com"}}, 1, 10)
	if err != nil || total != 1 || got[0].ID != res.User.ID {
		t.Errorf("filter by the new userName: %v %d %v", got, total, err)
	}
	// The user's first sign-in, under the new name, binds them.
	u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "jo.new@example.com",
		Username: "jo.new@example.com", UserNameKey: "jo.new@example.com"})
	if err != nil || u.ID != res.User.ID || u.Username != "jo.old@example.com" {
		t.Errorf("sign-in under the new name: %+v %v", u, err)
	}
	// A POST of the new name is the same user.
	if _, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "jo.new@example.com"}); err == nil {
		t.Error("a second user for the new userName")
	}
}

// TestSCIMConcurrentAdminDisables: SCIM disables of two admins at once neither deadlock nor both pass the last-admin
// check: with a third admin both succeed; with two, exactly one does and the other is a LastAdminError.
func TestSCIMConcurrentAdminDisables(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	var ids []int64
	for _, n := range []string{"a1@example.com", "a2@example.com", "a3@example.com"} {
		res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: n})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpdateUser(ctx, n, iam.UserPatch{Admin: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.User.ID)
	}
	names := []string{"a1@example.com", "a2@example.com"}
	race := func() []error {
		errs := make([]error, 2)
		start := make(chan struct{})
		done := make(chan struct{}, 2)
		for i := range 2 {
			go func() {
				<-start
				if i == 0 {
					_, errs[i] = s.SCIMReplaceUser(ctx, entra, ids[i], iam.SCIMUser{UserName: names[i], Active: ptr(false)})
				} else {
					_, errs[i] = s.SCIMDeleteUser(ctx, entra, ids[i])
				}
				done <- struct{}{}
			}()
		}
		close(start)
		<-done
		<-done
		return errs
	}
	reset := func() {
		t.Helper()
		if _, err := s.Pool().Exec(ctx, `UPDATE users SET disabled = false, scim_disabled_at = NULL, scim_deleted_at = NULL
			WHERE id = ANY($1)`, ids[:2]); err != nil {
			t.Fatal(err)
		}
	}
	for round := range 20 {
		reset()
		if errs := race(); errs[0] != nil || errs[1] != nil {
			t.Fatalf("round %d, three admins: %v", round, errs)
		}
	}
	if _, err := s.Pool().Exec(ctx, "UPDATE users SET admin = false WHERE id = $1", ids[2]); err != nil {
		t.Fatal(err)
	}
	for round := range 20 {
		reset()
		errs := race()
		var la *iam.LastAdminError
		failed := 0
		for _, err := range errs {
			switch {
			case err == nil:
			case errors.As(err, &la):
				failed++
			default:
				t.Fatalf("round %d, two admins: %v", round, err)
			}
		}
		if failed != 1 {
			t.Fatalf("round %d, two admins: %d refused, want 1 (%v)", round, failed, errs)
		}
	}
}

// TestAdminChangesAndSCIMKeepAnAdmin: an admin's disable, demotion or deletion (the users API, configuration as
// code) racing SCIM's disable of the other admin leaves one of them enabled: both count the admins under the same
// lock, so exactly one is refused.
func TestAdminChangesAndSCIMKeepAnAdmin(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "a1@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	scimAdmin := res.User.ID
	if _, err := s.UpdateUser(ctx, "a1@example.com", iam.UserPatch{Admin: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	changes := map[string]func() error{
		"disable": func() error {
			_, err := s.UpdateUser(ctx, "a2", iam.UserPatch{Disabled: ptr(true)})
			return err
		},
		"demote": func() error {
			_, err := s.UpdateUser(ctx, "a2", iam.UserPatch{Admin: ptr(false)})
			return err
		},
		"delete": func() error { return s.DeleteUser(ctx, "a2") },
	}
	for name, change := range changes {
		for round := range 20 {
			if _, err := s.Pool().Exec(ctx, `UPDATE users SET disabled = false, scim_disabled_at = NULL WHERE id = $1`,
				scimAdmin); err != nil {
				t.Fatal(err)
			}
			if _, err := s.GetUser(ctx, "a2"); errors.Is(err, iam.ErrNotFound) {
				if _, err := s.CreateUser(ctx, iam.NewUser{Username: "a2"}); err != nil {
					t.Fatal(err)
				}
			}
			if _, err := s.UpdateUser(ctx, "a2", iam.UserPatch{Admin: ptr(true), Disabled: ptr(false)}); err != nil {
				t.Fatal(err)
			}
			errs := make([]error, 2)
			start := make(chan struct{})
			var wg sync.WaitGroup
			wg.Add(2)
			go func() {
				defer wg.Done()
				<-start
				_, errs[0] = s.SCIMReplaceUser(ctx, entra, scimAdmin, iam.SCIMUser{UserName: "a1@example.com", Active: ptr(false)})
			}()
			go func() {
				defer wg.Done()
				<-start
				errs[1] = change()
			}()
			close(start)
			wg.Wait()
			var la *iam.LastAdminError
			switch {
			case errs[0] == nil && errs[1] == nil:
				t.Fatalf("%s, round %d: both passed, leaving no enabled admin", name, round)
			case errs[0] != nil && !errors.As(errs[0], &la):
				t.Fatalf("%s, round %d: SCIM: %v", name, round, errs[0])
			case errs[1] != nil && (!errors.Is(errs[1], iam.ErrInvalid) || !strings.Contains(errs[1].Error(), "last enabled admin")):
				t.Fatalf("%s, round %d: %v", name, round, errs[1])
			case errs[0] != nil && errs[1] != nil:
				t.Fatalf("%s, round %d: both refused: %v", name, round, errs)
			}
			var n int
			if err := s.Pool().QueryRow(ctx, "SELECT count(*) FROM users WHERE admin AND NOT disabled").Scan(&n); err != nil || n != 1 {
				t.Fatalf("%s, round %d: %d enabled admins (%v), want 1", name, round, n, err)
			}
		}
	}
}

// TestSCIMFindsKeyOnlyUsers: a user who signed in once and then uses only API keys is found by SCIM through the
// immutable ids of that sign-in: a POST with that externalId adopts them, and a PATCH giving a provisioned user
// that externalId merges it into them, so SCIM's active=false and DELETE reach their account without another
// sign-in.
func TestSCIMFindsKeyOnlyUsers(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	pol := iam.TokenPolicy{MaxLifetime: time.Hour, DefaultLifetime: time.Hour}
	signIn := func(sub, oid, name string) *iam.User {
		t.Helper()
		u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: sub, Username: name,
			SubjectIDs: []string{sub, oid}})
		if err != nil {
			t.Fatal(err)
		}
		return u
	}

	rob := signIn("pairwise-9", "obj-9", "rob")
	robKey, _, _ := s.CreateToken(ctx, rob.ID, iam.NewToken{Name: "ci"}, pol, iam.OriginAPI)
	res, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "rob.x@example.com", ExternalID: "obj-9"})
	if err != nil || !res.Adopted || res.User.ID != rob.ID {
		t.Fatalf("POST with the oid of a past sign-in: %+v %v", res, err)
	}
	if _, err := s.SCIMReplaceUser(ctx, corp, rob.ID, iam.SCIMUser{UserName: "rob.x@example.com", ExternalID: "obj-9",
		Active: ptr(false)}); err != nil || keyWorks(t, s, robKey) {
		t.Errorf("deactivate: %v, key works %v", err, keyWorks(t, s, robKey))
	}

	sue := signIn("pairwise-10", "obj-10", "sue")
	sueKey, _, _ := s.CreateToken(ctx, sue.ID, iam.NewToken{Name: "ci"}, pol, iam.OriginAPI)
	ghost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "sue.x@example.com"})
	if err != nil || !ghost.Created {
		t.Fatalf("POST without externalId: %+v %v", ghost, err)
	}
	r, err := s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: "sue.x@example.com", ExternalID: "obj-10"})
	if err != nil || r.User.ID != sue.ID || !r.Adopted || r.User.SCIM == nil {
		t.Fatalf("PATCH externalId to the oid of a past sign-in: %+v %v", r, err)
	}
	if _, err := s.SCIMDeleteUser(ctx, corp, ghost.User.ID); err != nil || keyWorks(t, s, sueKey) {
		t.Errorf("DELETE by the provisioned id: %v, key works %v", err, keyWorks(t, s, sueKey))
	}
}

// TestEnableWithSCIMDeactivationPending: an admin's enable of a user SCIM deactivated while the admin had them
// disabled applies SCIM's disable, with a warning, unless the user is the only enabled admin: then the enable
// stands, with a warning, as SCIM's own disable of them would be refused.
func TestEnableWithSCIMDeactivationPending(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	var ids []int64
	for _, n := range []string{"adm1@example.com", "adm2@example.com"} {
		res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: n})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := s.UpdateUser(ctx, n, iam.UserPatch{Admin: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.User.ID)
	}
	pending := func(name string, id int64) {
		t.Helper()
		if _, err := s.UpdateUser(ctx, name, iam.UserPatch{Disabled: ptr(true)}); err != nil {
			t.Fatal(err)
		}
		if _, err := s.SCIMReplaceUser(ctx, entra, id, iam.SCIMUser{UserName: name, Active: ptr(false)}); err != nil {
			t.Fatal(err)
		}
		if u := mustGetUser(t, s, name); u.SCIM.InactiveRequestedAt == nil {
			t.Fatalf("%s: no pending deactivation", name)
		}
	}
	// adm2 is enabled: adm1's enable applies SCIM's disable.
	pending("adm1@example.com", ids[0])
	u, warnings, err := s.UpdateUserWithWarnings(ctx, "adm1@example.com", iam.UserPatch{Disabled: ptr(false)})
	if err != nil || !u.Disabled || u.SCIM.DisabledAt == nil || len(warnings) != 1 || !strings.Contains(warnings[0], "stay disabled") {
		t.Fatalf("enable with another admin: %+v %v %v", u, warnings, err)
	}
	if _, err := s.UpdateUser(ctx, "adm1@example.com", iam.UserPatch{Disabled: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	// No enabled admin (the state the bootstrap token recovers from; the guard refuses every change that leads
	// there, so the database stands in): adm2 is disabled with SCIM's deactivation pending, and adm1 is no longer an
	// admin.
	pending("adm2@example.com", ids[1])
	if _, err := s.Pool().Exec(ctx, "UPDATE users SET admin = false WHERE id = $1", ids[0]); err != nil {
		t.Fatal(err)
	}
	u, warnings, err = s.UpdateUserWithWarnings(ctx, "adm2@example.com", iam.UserPatch{Disabled: ptr(false)})
	if err != nil || u.Disabled || u.SCIM.DisabledAt != nil || u.SCIM.InactiveRequestedAt != nil || len(warnings) != 1 ||
		!strings.Contains(warnings[0], "only enabled admin") {
		t.Fatalf("enable of the only admin: %+v %v %v", u, warnings, err)
	}
}

// TestSCIMRequestsRacingAMerge: a group add naming a provisioned user, and a PATCH of that user, racing the merge
// of that user into an existing account both succeed and reach the account: the group add locks its members and
// resolves them again after a merge (no foreign key violation, no lost membership, no deadlock), and the PATCH
// resolves the id again when the merge deleted the row it waited for (no 404).
func TestSCIMRequestsRacingAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	g, err := s.SCIMCreateGroup(ctx, corp, "Racers", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	for round := range 40 {
		oid := fmt.Sprintf("obj-r%d", round)
		acct, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-r" + strconv.Itoa(round),
			Username: fmt.Sprintf("racer%d", round), SubjectIDs: []string{"pairwise-r" + strconv.Itoa(round), oid}})
		if err != nil {
			t.Fatal(err)
		}
		userName := fmt.Sprintf("racer%d@example.com", round)
		ghost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: userName})
		if err != nil || !ghost.Created {
			t.Fatalf("round %d: %+v %v", round, ghost, err)
		}
		var (
			mergeErr, addErr, patchErr error
			patched                    *iam.SCIMResult
			wg                         sync.WaitGroup
		)
		start := make(chan struct{})
		wg.Add(3)
		go func() {
			defer wg.Done()
			<-start
			_, mergeErr = s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: userName, ExternalID: oid})
		}()
		go func() {
			defer wg.Done()
			<-start
			// Renamed too: the update of its key columns must not hold up the merge's move of memberships.
			_, addErr = s.SCIMUpdateGroup(ctx, corp, g.Group.ID, iam.SCIMGroupChange{Add: []int64{ghost.User.ID},
				DisplayName: ptr(fmt.Sprintf("Racers %d", round))})
		}()
		go func() {
			defer wg.Done()
			<-start
			patched, patchErr = s.SCIMPatchUser(ctx, corp, ghost.User.ID, func(cur *iam.User) (iam.SCIMUser, error) {
				return iam.SCIMUser{UserName: cur.SCIM.UserName, ExternalID: cur.SCIM.ExternalID, DisplayName: "Racer"}, nil
			})
		}()
		close(start)
		wg.Wait()
		if mergeErr != nil || addErr != nil || patchErr != nil {
			t.Fatalf("round %d: merge %v, group add %v, patch %v", round, mergeErr, addErr, patchErr)
		}
		// The PATCH served before the merge returns the provisioned user; after it, the account.
		if id := patched.User.ID; id != acct.ID && id != ghost.User.ID {
			t.Fatalf("round %d: the PATCH returned user %d, want %d or %d", round, id, ghost.User.ID, acct.ID)
		}
		var member bool
		if err := s.Pool().QueryRow(ctx, "SELECT EXISTS (SELECT 1 FROM group_members WHERE group_id = $1 AND user_id = $2)",
			g.Group.ID, acct.ID).Scan(&member); err != nil || !member {
			t.Fatalf("round %d: the account is not a member of the group (%v)", round, err)
		}
	}
}

// TestSCIMReadsAfterAMerge: a SCIM request that names a provisioned user returns the account the user was merged
// into, never "not found", when the merge commits just before it reads the user. The hook runs the merge there, where
// a racing one commits: after the transaction of a POST or a PATCH (which then returns the account the user is now),
// or as a GET starts. The SCIM id and the user are read in one statement: a merge committing between a lookup of the
// id and the read of the user it names would leave the read with a deleted user.
func TestSCIMReadsAfterAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	t.Cleanup(func() { iam.SetSCIMUserReadHook(nil) })
	mergeNext := func(merge func() error) {
		iam.SetSCIMUserReadHook(func() {
			iam.SetSCIMUserReadHook(nil)
			if err := merge(); err != nil {
				t.Errorf("merge: %v", err)
			}
		})
	}
	for i, req := range []string{"POST", "PATCH", "PUT", "GET"} {
		t.Run(req, func(t *testing.T) {
			oid, pairwise := fmt.Sprintf("obj-m%d", i), fmt.Sprintf("pairwise-m%d", i)
			signIn := func(subjects ...string) (*iam.User, error) {
				return s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: pairwise,
					Username: fmt.Sprintf("merged%d", i), SubjectIDs: subjects})
			}
			userName := fmt.Sprintf("merged%d@example.com", i)
			var (
				acct *iam.User
				got  *iam.User
				err  error
			)
			if req == "POST" {
				// The POST does not match the account (its externalId is no subject of the account's yet); a sign-in
				// that brings it merges the user the POST created.
				if acct, err = signIn(pairwise); err != nil {
					t.Fatal(err)
				}
				mergeNext(func() error { _, err := signIn(pairwise, oid); return err })
				var res *iam.SCIMResult
				if res, err = s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: userName, ExternalID: oid}); err == nil {
					got = res.User
				}
			} else {
				if acct, err = signIn(pairwise, oid); err != nil {
					t.Fatal(err)
				}
				var ghost *iam.SCIMResult
				if ghost, err = s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: userName}); err != nil || !ghost.Created {
					t.Fatalf("%+v %v", ghost, err)
				}
				// SCIM's PUT of the externalId merges the user into the account.
				mergeNext(func() error {
					_, err := s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: userName, ExternalID: oid})
					return err
				})
				var res *iam.SCIMResult
				switch req {
				case "PATCH":
					res, err = s.SCIMPatchUser(ctx, corp, ghost.User.ID, func(cur *iam.User) (iam.SCIMUser, error) {
						return iam.SCIMUser{UserName: cur.SCIM.UserName, ExternalID: cur.SCIM.ExternalID, DisplayName: "Merged"}, nil
					})
				case "PUT":
					res, err = s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: userName, DisplayName: "Merged"})
				case "GET":
					got, err = s.SCIMGetUser(ctx, corp, ghost.User.ID)
				}
				if res != nil {
					got = res.User
				}
			}
			if err != nil || got == nil || got.ID != acct.ID {
				t.Fatalf("got %+v %v, want the account (user %d)", got, err, acct.ID)
			}
		})
	}
}

// TestSCIMGroupsReadAfterAMerge: the groups of a provisioned user, read by SCIM id (for the orphan check of a SCIM
// DELETE or a PATCH active=false) as a merge commits, are the account's: the memberships the merge moved there. The
// hook runs the merge just before the read; the id and the memberships are read in one statement.
func TestSCIMGroupsReadAfterAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	acct, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-g",
		Username: "grouped", SubjectIDs: []string{"pairwise-g", "obj-g"}})
	if err != nil {
		t.Fatal(err)
	}
	ghost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "grouped@example.com"})
	if err != nil || !ghost.Created {
		t.Fatalf("%+v %v", ghost, err)
	}
	g, err := s.SCIMCreateGroup(ctx, corp, "Grouped", "", []int64{ghost.User.ID})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { iam.SetSCIMUserReadHook(nil) })
	iam.SetSCIMUserReadHook(func() {
		iam.SetSCIMUserReadHook(nil)
		if _, err := s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: "grouped@example.com",
			ExternalID: "obj-g"}); err != nil {
			t.Errorf("merge: %v", err)
		}
	})
	ids, err := s.SCIMUserGroupIDs(ctx, ghost.User.ID)
	if err != nil || !slices.Equal(ids, []int64{g.Group.ID}) {
		t.Fatalf("groups %v %v, want [%d]", ids, err, g.Group.ID)
	}
	if u := mustGetUser(t, s, acct.Username); !slices.Contains(u.Groups, g.Group.Name) {
		t.Fatalf("the merge did not run: the account's groups are %v", u.Groups)
	}
}

// TestAdminGroupUpdateRacingAMerge: an admin's update of a group that names a provisioned user as a manual member,
// racing the merge of that user into an existing account, either names a user that no longer exists (a 400: the
// merge committed before the update looked it up) or reaches the account; it never fails on the memberships'
// foreign key or deadlocks, as it locks its members before the group, as the SCIM path does. In every other round the
// provisioned user is already a member, so the merge moves that membership into the group during the update.
func TestAdminGroupUpdateRacingAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "admin-racers"}); err != nil {
		t.Fatal(err)
	}
	var reached, gone int
	for round := range 100 {
		oid := fmt.Sprintf("obj-a%d", round)
		acct, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "pairwise-a" + strconv.Itoa(round),
			Username: fmt.Sprintf("admracer%d", round), SubjectIDs: []string{"pairwise-a" + strconv.Itoa(round), oid}})
		if err != nil {
			t.Fatal(err)
		}
		userName := fmt.Sprintf("admracer%d@example.com", round)
		ghost, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: userName})
		if err != nil || !ghost.Created {
			t.Fatalf("round %d: %+v %v", round, ghost, err)
		}
		if round%2 == 0 {
			// Already a member: the merge then moves the membership into the group while the update runs.
			if _, err := s.UpdateGroup(ctx, "admin-racers", &iam.Group{Members: []string{ghost.User.Username}}); err != nil {
				t.Fatal(err)
			}
		}
		var (
			mergeErr, updErr error
			wg               sync.WaitGroup
		)
		start := make(chan struct{})
		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_, mergeErr = s.SCIMReplaceUser(ctx, corp, ghost.User.ID, iam.SCIMUser{UserName: userName, ExternalID: oid})
		}()
		go func() {
			defer wg.Done()
			<-start
			_, updErr = s.UpdateGroup(ctx, "admin-racers", &iam.Group{Description: fmt.Sprintf("round %d", round),
				Members: []string{ghost.User.Username}})
		}()
		close(start)
		wg.Wait()
		if mergeErr != nil {
			t.Fatalf("round %d: merge: %v", round, mergeErr)
		}
		if updErr != nil {
			if !errors.Is(updErr, iam.ErrInvalid) || !strings.Contains(updErr.Error(), "does not exist") {
				t.Fatalf("round %d: group update: %v", round, updErr)
			}
			gone++
			continue
		}
		var member bool
		if err := s.Pool().QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM group_members m JOIN groups g ON g.id = m.group_id
			WHERE g.name = 'admin-racers' AND m.user_id = $1 AND 'local' = ANY(m.sources))`, acct.ID).Scan(&member); err != nil || !member {
			t.Fatalf("round %d: the account is not a manual member of the group (%v)", round, err)
		}
		reached++
	}
	t.Logf("%d updates reached the account, %d found the provisioned user gone", reached, gone)
}

// TestAdminGroupUpdateWithSCIMLinkDuringAMerge: an admin's save of a SCIM-linked group (scim set, the link the same
// or a new one) that drops a provisioned user from the group, while a merge of that user moves a membership into
// the group and then deletes the user, does not deadlock. The merge is stood in for by a transaction that holds the
// group FOR KEY SHARE (its membership insert) when the save starts, and deletes the user once the save waits (or
// has finished).
// Before the fix the save locked the group FOR NO KEY UPDATE, removed the user's membership, and only then took FOR
// UPDATE in linkGroup: it waited for the merge, whose delete waited for that membership (40P01).
func TestAdminGroupUpdateWithSCIMLinkDuringAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for round, relink := range []bool{false, true} {
		g := fmt.Sprintf("linked%d", round)
		linked := fmt.Sprintf("Linked %d", round)
		link := linked
		if relink {
			link = fmt.Sprintf("Relinked %d", round)
		}
		var ids []int64
		for _, n := range []string{"ghost", "acct"} {
			u, err := s.CreateUser(ctx, iam.NewUser{Username: fmt.Sprintf("%s%d", n, round), Password: "a-long-password-1"})
			if err != nil {
				t.Fatal(err)
			}
			ids = append(ids, u.ID)
		}
		ghost, acct := ids[0], ids[1]
		if _, err := s.CreateGroup(ctx, &iam.Group{Name: g, Members: []string{fmt.Sprintf("ghost%d", round)},
			SCIM: &iam.GroupSCIM{Provider: "corp", DisplayName: linked}}); err != nil {
			t.Fatal(err)
		}
		var gid int64
		if err := s.Pool().QueryRow(ctx, "SELECT id FROM groups WHERE name = $1", g).Scan(&gid); err != nil {
			t.Fatal(err)
		}
		// The merge: the user it deletes, then the membership it moves into the group.
		tctx, cancel := context.WithTimeout(ctx, 30*time.Second)
		tx, err := s.Pool().Begin(tctx)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = tx.Rollback(context.Background()); cancel() })
		if _, err := tx.Exec(tctx, "SELECT FROM users WHERE id = $1 FOR UPDATE", ghost); err != nil {
			t.Fatal(err)
		}
		if _, err := tx.Exec(tctx, "INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local}')",
			gid, acct); err != nil {
			t.Fatal(err)
		}
		done := make(chan error, 1)
		go func() {
			_, err := s.UpdateGroup(tctx, g, &iam.Group{Members: []string{}, SCIM: &iam.GroupSCIM{Provider: "corp", DisplayName: link}})
			done <- err
		}()
		// The save either waits for the merge (a lock on the group) or, needing no such lock, finishes first.
		var (
			saveErr  error
			finished bool
		)
		for deadline := time.Now().Add(10 * time.Second); !finished; time.Sleep(20 * time.Millisecond) {
			var waiting int
			if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'
				AND datname = current_database()`).Scan(&waiting); err != nil {
				t.Fatal(err)
			}
			if waiting > 0 {
				break
			}
			select {
			case saveErr = <-done:
				finished = true
			default:
			}
			if !finished && time.Now().After(deadline) {
				t.Fatalf("round %d: the save neither waited nor finished", round)
			}
		}
		_, mergeErr := tx.Exec(tctx, "DELETE FROM users WHERE id = $1", ghost)
		if mergeErr == nil {
			mergeErr = tx.Commit(tctx)
		}
		if !finished {
			saveErr = <-done
		}
		if saveErr != nil || mergeErr != nil {
			t.Fatalf("round %d (link %q): save %v, merge %v", round, link, saveErr, mergeErr)
		}
	}
}

// TestSCIMGroupUpdateDuringAMerge: a SCIM group change does not wait for a merge in flight that is moving
// memberships into the group (which holds the group FOR KEY SHARE, through the foreign key): it locks the group FOR
// NO KEY UPDATE. FOR UPDATE would wait, and could deadlock with that merge.
func TestSCIMGroupUpdateDuringAMerge(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	var ids []int64
	for _, n := range []string{"m1@example.com", "m2@example.com"} {
		res, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: n})
		if err != nil {
			t.Fatal(err)
		}
		ids = append(ids, res.User.ID)
	}
	g, err := s.SCIMCreateGroup(ctx, corp, "Movers", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	// Stand in for a merge moving a membership into the group, not yet committed.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, ARRAY['scim:corp'])",
		g.Group.ID, ids[0]); err != nil {
		t.Fatal(err)
	}
	wctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	if _, err := s.SCIMUpdateGroup(wctx, corp, g.Group.ID, iam.SCIMGroupChange{Add: []int64{ids[1]}}); err != nil {
		t.Fatalf("group change while a merge moves a membership into the group: %v", err)
	}
}

// TestSCIMPatchHoldsMatchLocks: a PATCH that changes externalId holds the match lock on the new value, as SCIM's
// POST and a sign-in carrying that id do, so it does not run alongside the sign-in of the same person (each would
// miss the other, and both accounts would stay).
func TestSCIMPatchHoldsMatchLocks(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	res, err := s.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "val@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	// Stand in for a sign-in carrying obj-11, holding its match lock.
	tx, err := s.Pool().Begin(ctx)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = tx.Rollback(ctx) }()
	if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('scim-match:oidc:corp:obj-11', 0))"); err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() {
		_, err := s.SCIMReplaceUser(ctx, corp, res.User.ID, iam.SCIMUser{UserName: "val@example.com", ExternalID: "obj-11"})
		done <- err
	}()
	deadline := time.Now().Add(10 * time.Second)
	for {
		var waiting int
		if err := s.Pool().QueryRow(ctx, `SELECT count(*) FROM pg_stat_activity WHERE wait_event_type = 'Lock'
			AND wait_event = 'advisory' AND datname = current_database()`).Scan(&waiting); err != nil {
			t.Fatal(err)
		}
		if waiting > 0 {
			break
		}
		select {
		case err := <-done:
			t.Fatalf("the PATCH ran without the match lock on its new externalId: %v", err)
		default:
		}
		if time.Now().After(deadline) {
			t.Fatal("the PATCH neither waited nor finished")
		}
		time.Sleep(20 * time.Millisecond)
	}
	if err := tx.Commit(ctx); err != nil {
		t.Fatal(err)
	}
	if err := <-done; err != nil {
		t.Fatal(err)
	}
}

// TestSCIMCaseDuplicates: two existing users of the provider whose ids differ only by case make a SCIM POST of that
// name a 409 that says so; neither is adopted.
func TestSCIMCaseDuplicates(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	for i, id := range []string{"Sam@Example.com", "sam@example.com"} {
		if _, err := s.CreateExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: id,
			Username: []string{"sam1", "sam2"}[i]}); err != nil {
			t.Fatal(err)
		}
	}
	_, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "SAM@example.com"})
	st, typ := scimStatus(err)
	if st != http.StatusConflict || typ != "uniqueness" || !strings.Contains(err.Error(), "differ only by case") {
		t.Fatalf("POST with case duplicates: %d %s %v", st, typ, err)
	}
	users, _ := s.ListUsers(ctx)
	for _, u := range users {
		if u.SCIM != nil {
			t.Errorf("%s was adopted", u.Username)
		}
	}
	// A username taken by a local user is a conflict too, not an adoption.
	mustUser(t, s, iam.NewUser{Username: "local@example.com"})
	if _, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "local@example.com"}); err == nil {
		t.Error("SCIM took over a local user's username")
	} else if st, _ := scimStatus(err); st != http.StatusConflict {
		t.Errorf("local username: %v", err)
	}
}

// TestRevokeDisabledTokens: keys SCIM disabled are revoked once disabled long enough; others are left alone.
func TestRevokeDisabledTokens(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "kim@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	pol := iam.TokenPolicy{MaxLifetime: time.Hour, DefaultLifetime: time.Hour}
	old, oldTok, _ := s.CreateToken(ctx, res.User.ID, iam.NewToken{Name: "old"}, pol, iam.OriginAPI)
	_, _, _ = s.CreateToken(ctx, res.User.ID, iam.NewToken{Name: "new"}, pol, iam.OriginAPI)
	local := mustUser(t, s, iam.NewUser{Username: "keep"})
	keep, keepTok, _ := s.CreateToken(ctx, local.ID, iam.NewToken{Name: "keep"}, pol, iam.OriginAPI)
	if _, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "kim@example.com", Active: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET disabled_at = now() - interval '31 days' WHERE id = $1", oldTok.ID); err != nil {
		t.Fatal(err)
	}
	// Keys marked disabled whose owner is not disabled by SCIM (enabled, or disabled by an admin) are not SCIM's to
	// revoke.
	adminOff := mustUser(t, s, iam.NewUser{Username: "admin-off"})
	_, offTok, _ := s.CreateToken(ctx, adminOff.ID, iam.NewToken{Name: "off"}, pol, iam.OriginAPI)
	if _, err := s.UpdateUser(ctx, "admin-off", iam.UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET disabled_at = now() - interval '31 days' WHERE id = ANY($1)",
		[]int64{oldTok.ID, offTok.ID, keepTok.ID}); err != nil {
		t.Fatal(err)
	}
	var audits []string
	s.OnAudit(func(_ context.Context, tx pgx.Tx, action, target string, details map[string]any) error {
		var n int // the key is already gone in the transaction that audits it
		if err := tx.QueryRow(context.Background(), "SELECT count(*) FROM tokens WHERE id = $1", details["token"]).Scan(&n); err != nil || n != 0 {
			t.Errorf("audit before the DELETE: %d %v", n, err)
		}
		audits = append(audits, fmt.Sprintf("%s %s %v", action, target, details["token"]))
		return nil
	})
	revoked, err := s.RevokeDisabledTokens(ctx, 30*24*time.Hour)
	if err != nil || len(revoked) != 1 || revoked[0].ID != oldTok.ID || revoked[0].Owner != "kim@example.com" {
		t.Fatalf("revoked %+v %v", revoked, err)
	}
	if want := fmt.Sprintf("token.revoke kim@example.com %d", oldTok.ID); !slices.Equal(audits, []string{want}) {
		t.Errorf("audits = %v, want %s", audits, want)
	}
	var left int
	if err := s.Pool().QueryRow(ctx, "SELECT count(*) FROM tokens WHERE id = ANY($1)", []int64{offTok.ID, keepTok.ID}).
		Scan(&left); err != nil || left != 2 {
		t.Errorf("keys of owners SCIM did not disable: %d left, %v", left, err)
	}
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET disabled_at = NULL WHERE id = $1", keepTok.ID); err != nil {
		t.Fatal(err)
	}
	// An audit that fails keeps the keys.
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET disabled_at = now() - interval '31 days' WHERE user_id = $1",
		res.User.ID); err != nil {
		t.Fatal(err)
	}
	s.OnAudit(func(context.Context, pgx.Tx, string, string, map[string]any) error {
		return errors.New("audit log down")
	})
	if revoked, err := s.RevokeDisabledTokens(ctx, 30*24*time.Hour); err == nil || len(revoked) != 0 {
		t.Errorf("revoked without an audit entry: %+v %v", revoked, err)
	}
	s.OnAudit(nil)
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET disabled_at = now() WHERE user_id = $1", res.User.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "kim@example.com", Active: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	if keyWorks(t, s, old) {
		t.Error("a revoked key came back with its owner")
	}
	toks, _ := s.ListTokens(ctx, iam.TokenFilter{UserID: res.User.ID})
	if len(toks) != 1 || toks[0].Name != "new" || toks[0].DisabledAt != nil {
		t.Errorf("kim's keys after reactivation: %+v", toks)
	}
	if !keyWorks(t, s, keep) {
		t.Error("an unrelated key was revoked")
	}
}

// TestAdminDisableWinsOverSCIM: SCIM active=true does not enable a user an admin disabled; an admin enabling a
// user SCIM disabled enables their keys too.
func TestAdminDisableWinsOverSCIM(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	res, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "lee@example.com"})
	if _, err := s.UpdateUser(ctx, "lee@example.com", iam.UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}
	r2, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "lee@example.com", Active: ptr(true)})
	if err != nil || !r2.User.Disabled || r2.Enabled {
		t.Fatalf("SCIM enabled an admin-disabled user: %+v %v", r2, err)
	}
	// A PATCH of another attribute leaves the state alone.
	r3, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "lee@example.com", DisplayName: "Lee"})
	if err != nil || r3.User.SCIM.DisabledAt != nil {
		t.Fatalf("a PATCH without active recorded a SCIM disable: %+v %v", r3.User.SCIM, err)
	}
	// The admin disabled first; then the provider sends active=false and active=true: still disabled.
	for _, active := range []bool{false, true} {
		r, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "lee@example.com", Active: ptr(active)})
		if err != nil || !r.User.Disabled || r.Enabled || r.User.SCIM.DisabledAt != nil {
			t.Fatalf("active=%v after an admin disable: %+v %+v %v", active, r, r.User.SCIM, err)
		}
	}
	// SCIM's last word was active=true: an admin's enable is an enable.
	if u := mustGetUser(t, s, "lee@example.com"); u.SCIM.InactiveRequestedAt != nil {
		t.Errorf("an inactive request after active=true: %+v", u.SCIM)
	}
	// SCIM's active=false on the admin-disabled user is recorded; the admin enabling them gets it applied, audited.
	var audits []string
	s.OnAudit(func(_ context.Context, _ pgx.Tx, action, target string, _ map[string]any) error {
		audits = append(audits, action+" "+target)
		return nil
	})
	if _, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "lee@example.com", Active: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if u := mustGetUser(t, s, "lee@example.com"); u.SCIM.InactiveRequestedAt == nil || u.SCIM.DisabledAt != nil {
		t.Fatalf("active=false on an admin-disabled user: %+v", u.SCIM)
	}
	leeKey, _, _ := s.CreateToken(ctx, res.User.ID, iam.NewToken{Name: "k"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	u, err := s.UpdateUser(ctx, "lee@example.com", iam.UserPatch{Disabled: ptr(false)})
	if err != nil || !u.Disabled || u.SCIM.DisabledAt == nil || u.SCIM.InactiveRequestedAt != nil || keyWorks(t, s, leeKey) ||
		!slices.Equal(audits, []string{"scim.user.inactive-applied lee@example.com"}) {
		t.Fatalf("admin enable after SCIM's active=false: %+v %+v %v, audits %v", u, u.SCIM, err, audits)
	}
	s.OnAudit(nil)
	// Now SCIM's disable: active=true enables the user and the key.
	if r, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "lee@example.com", Active: ptr(true)}); err != nil ||
		r.User.Disabled || !keyWorks(t, s, leeKey) {
		t.Fatalf("active=true after the applied request: %+v %v", r, err)
	}
	if _, err := s.UpdateUser(ctx, "lee@example.com", iam.UserPatch{Disabled: ptr(true)}); err != nil {
		t.Fatal(err)
	}

	// Nor does a SCIM DELETE followed by a POST (a restore) enable them.
	if _, err := s.SCIMDeleteUser(ctx, entra, res.User.ID); err != nil {
		t.Fatal(err)
	}
	r4, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "lee@example.com", Active: ptr(true)})
	if err != nil || !r4.Restored || !r4.User.Disabled {
		t.Fatalf("a restore enabled an admin-disabled user: %+v %v", r4, err)
	}
	// A user SCIM disabled, deleted and restored comes back enabled.
	res5, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "kim@example.com"})
	if _, err := s.SCIMReplaceUser(ctx, entra, res5.User.ID, iam.SCIMUser{UserName: "kim@example.com", Active: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMDeleteUser(ctx, entra, res5.User.ID); err != nil {
		t.Fatal(err)
	}
	if r, err := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "kim@example.com"}); err != nil || r.User.Disabled {
		t.Fatalf("restore of a SCIM-disabled user: %+v %v", r, err)
	}

	res, _ = s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "max@example.com"})
	secret, _, _ := s.CreateToken(ctx, res.User.ID, iam.NewToken{Name: "k"}, iam.TokenPolicy{MaxLifetime: time.Hour,
		DefaultLifetime: time.Hour}, iam.OriginAPI)
	if _, err := s.SCIMReplaceUser(ctx, entra, res.User.ID, iam.SCIMUser{UserName: "max@example.com", Active: ptr(false)}); err != nil {
		t.Fatal(err)
	}
	u, err = s.UpdateUser(ctx, "max@example.com", iam.UserPatch{Disabled: ptr(false)})
	if err != nil || u.Disabled || u.SCIM.DisabledAt != nil || !keyWorks(t, s, secret) {
		t.Errorf("admin enable: %+v %v, key works %v", u, err, keyWorks(t, s, secret))
	}
}

// TestMembershipSources: a member added by hand, by SSO claims and by SCIM stays while any of them has them in the
// group, and each removes only its own.
func TestMembershipSources(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "devs", ExternalNames: []string{"idp-devs"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.LinkGroupSCIM(ctx, "devs", iam.GroupSCIM{Provider: "entra", DisplayName: "Developers"}); err != nil {
		t.Fatal(err)
	}
	res, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "ann@example.com"})
	ann := res.User
	g, _ := s.GetGroup(ctx, "devs")
	sg, err := s.SCIMUpdateGroup(ctx, entra, g.ID, iam.SCIMGroupChange{Add: []int64{ann.ID}})
	if err != nil || len(sg.Members) != 1 {
		t.Fatalf("SCIM add: %+v %v", sg, err)
	}
	// By hand too, then the SCIM client removes her: she stays, as a manual member.
	if _, err := s.UpdateGroup(ctx, "devs", &iam.Group{ExternalNames: []string{"idp-devs"}, Members: []string{"ann@example.com"},
		SCIM: &iam.GroupSCIM{Provider: "entra", DisplayName: "developers"}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.SCIMUpdateGroup(ctx, entra, g.ID, iam.SCIMGroupChange{Remove: []int64{ann.ID}}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.GroupIDs(ctx, ann.ID); !slices.Equal(ids, []int64{g.ID}) {
		t.Errorf("after the SCIM removal ann's groups are %v", ids)
	}
	g, _ = s.GetGroup(ctx, "devs")
	if !slices.Equal(g.Members, []string{"ann@example.com"}) || len(g.SCIMMembers) != 0 {
		t.Errorf("group %+v", g)
	}
	// SCIM adds her again and the admin removes her by hand: she stays, as a SCIM member.
	if _, err := s.SCIMUpdateGroup(ctx, entra, g.ID, iam.SCIMGroupChange{Replace: &[]int64{ann.ID}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateGroup(ctx, "devs", &iam.Group{ExternalNames: []string{"idp-devs"}}); err != nil {
		t.Fatal(err)
	}
	g, _ = s.GetGroup(ctx, "devs")
	if len(g.Members) != 0 || !slices.Equal(g.SCIMMembers, []string{"ann@example.com"}) {
		t.Errorf("after the manual removal: members %v, SCIM members %v", g.Members, g.SCIMMembers)
	}
	// An SSO sign-in without the group's claim drops only the SSO source; SCIM's stays.
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "ann@example.com",
		Username: "ann@example.com", UserNameKey: "ann@example.com", Groups: []string{"idp-devs"}}); err != nil {
		t.Fatal(err)
	}
	g, _ = s.GetGroup(ctx, "devs")
	if !slices.Equal(g.SSOMembers, []string{"ann@example.com"}) || !slices.Equal(g.SCIMMembers, []string{"ann@example.com"}) {
		t.Errorf("after an SSO sign-in: %+v", g)
	}
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "ann@example.com",
		Username: "ann@example.com"}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.GroupIDs(ctx, ann.ID); len(ids) != 1 {
		t.Errorf("after an SSO sign-in without the claim, ann's groups are %v", ids)
	}
	// SCIM's replace with nobody removes her for good.
	if _, err := s.SCIMUpdateGroup(ctx, entra, g.ID, iam.SCIMGroupChange{Replace: &[]int64{}}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.GroupIDs(ctx, ann.ID); len(ids) != 0 {
		t.Errorf("after every source removed her, ann's groups are %v", ids)
	}
}

// TestMembershipOlderNodes: during a rolling upgrade, nodes of the previous release write group_members with origin
// only, ON CONFLICT (group_id, user_id). The trigger gives their rows the matching source, so an SSO membership
// written by an older node is not mistaken for a manual one, and a SCIM-only row keeps working with them.
func TestMembershipOlderNodes(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	g, _ := s.CreateGroup(ctx, &iam.Group{Name: "ops"})
	a := mustUser(t, s, iam.NewUser{Username: "a"})
	b := mustUser(t, s, iam.NewUser{Username: "b"})
	pool := s.Pool()
	exec := func(q string, args ...any) {
		t.Helper()
		if _, err := pool.Exec(ctx, q, args...); err != nil {
			t.Fatal(err)
		}
	}
	// The previous release's SSO login: INSERT ... origin 'sso' ON CONFLICT DO NOTHING.
	exec(`INSERT INTO group_members (group_id, user_id, origin) VALUES ($1, $2, 'sso') ON CONFLICT DO NOTHING`, g.ID, a.ID)
	// Its setMembers: INSERT ... 'manual' ON CONFLICT (group_id, user_id) DO UPDATE SET origin = 'manual'.
	exec(`INSERT INTO group_members (group_id, user_id, origin) VALUES ($1, $2, 'manual')
		ON CONFLICT (group_id, user_id) DO UPDATE SET origin = 'manual'`, g.ID, b.ID)
	sources := func(uid int64) ([]string, string) {
		var src []string
		var origin string
		if err := pool.QueryRow(ctx, "SELECT sources, origin FROM group_members WHERE group_id = $1 AND user_id = $2",
			g.ID, uid).Scan(&src, &origin); err != nil && !errors.Is(err, pgx.ErrNoRows) {
			t.Fatal(err)
		}
		return src, origin
	}
	if src, origin := sources(a.ID); !slices.Equal(src, []string{"sso"}) || origin != "sso" {
		t.Errorf("an older node's SSO row: %v %s", src, origin)
	}
	if src, origin := sources(b.ID); !slices.Equal(src, []string{"local"}) || origin != "manual" {
		t.Errorf("an older node's manual row: %v %s", src, origin)
	}
	// The older node makes a's SSO row manual too: both sources.
	exec(`INSERT INTO group_members (group_id, user_id, origin) VALUES ($1, $2, 'manual')
		ON CONFLICT (group_id, user_id) DO UPDATE SET origin = 'manual'`, g.ID, a.ID)
	if src, origin := sources(a.ID); !slices.Equal(src, []string{"sso", "local"}) || origin != "manual" {
		t.Errorf("an older node's manual update of an SSO row: %v %s", src, origin)
	}
	// A SCIM-only row has origin 'scim', which the older node's deletes (origin 'manual' or 'sso') leave alone.
	exec(`INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{scim:entra}')
		ON CONFLICT (group_id, user_id) DO UPDATE SET sources = '{scim:entra}'`, g.ID, b.ID)
	if src, origin := sources(b.ID); !slices.Equal(src, []string{"scim:entra"}) || origin != "scim" {
		t.Errorf("a SCIM row: %v %s", src, origin)
	}
	exec(`DELETE FROM group_members WHERE group_id = $1 AND origin = 'manual'`, g.ID)
	if ids, _ := s.GroupIDs(ctx, b.ID); len(ids) != 1 {
		t.Errorf("an older node's manual delete removed a SCIM membership")
	}
	// The older node's deletes by origin on rows with more than one source remove only that origin's source: the
	// SCIM membership stays (the identity provider would not send it again).
	exec(`INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{sso,scim:entra}')
		ON CONFLICT (group_id, user_id) DO UPDATE SET sources = '{sso,scim:entra}'`, g.ID, a.ID)
	exec(`INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local,scim:entra}')
		ON CONFLICT (group_id, user_id) DO UPDATE SET sources = '{local,scim:entra}'`, g.ID, b.ID)
	exec(`DELETE FROM group_members WHERE user_id = $1 AND origin = 'sso'`, a.ID)     // its sign-in
	exec(`DELETE FROM group_members WHERE group_id = $1 AND origin = 'manual'`, g.ID) // its setMembers
	if src, origin := sources(a.ID); !slices.Equal(src, []string{"scim:entra"}) || origin != "scim" {
		t.Errorf("an older node's SSO delete of an SSO and SCIM row: %v %s", src, origin)
	}
	if src, origin := sources(b.ID); !slices.Equal(src, []string{"scim:entra"}) || origin != "scim" {
		t.Errorf("an older node's manual delete of a manual and SCIM row: %v %s", src, origin)
	}
	// Deleting a user or a group still removes all its memberships (cascades are not kept).
	c := mustUser(t, s, iam.NewUser{Username: "c"})
	exec(`INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local,sso,scim:entra}')`, g.ID, c.ID)
	if err := s.DeleteUser(ctx, "c"); err != nil {
		t.Fatal(err)
	}
	g2, _ := s.CreateGroup(ctx, &iam.Group{Name: "ops2"})
	exec(`INSERT INTO group_members (group_id, user_id, sources) VALUES ($1, $2, '{local,scim:entra}')`, g2.ID, b.ID)
	if err := s.DeleteGroup(ctx, "ops2"); err != nil {
		t.Fatal(err)
	}
	var left int
	if err := pool.QueryRow(ctx, "SELECT count(*) FROM group_members WHERE user_id = $1 OR group_id = $2", c.ID, g2.ID).
		Scan(&left); err != nil || left != 0 {
		t.Errorf("rows left after deleting their user or group: %d %v", left, err)
	}
	exec(`DELETE FROM group_members WHERE user_id = $1`, a.ID)

	// The new release reads the older node's SSO row as SSO: a sign-in without the claim drops it.
	exec(`INSERT INTO group_members (group_id, user_id, origin) VALUES ($1, $2, 'sso')`, g.ID, a.ID)
	if _, err := pool.Exec(ctx, "UPDATE users SET source = 'saml:entra', external_id = 'a' WHERE id = $1", a.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:entra", ExternalID: "a", Username: "a"}); err != nil {
		t.Fatal(err)
	}
	if ids, _ := s.GroupIDs(ctx, a.ID); len(ids) != 0 {
		t.Errorf("an older node's SSO row was kept as if manual: %v", ids)
	}
}

// TestSCIMGroupLinking: SCIM finds only groups linked to its own provider. A POST of a displayName whose group name
// is taken by an unlinked group (local, or another provider's) creates a group of its own, never a takeover; an
// admin's link lets the SCIM client manage the group's SCIM members; a SCIM DELETE of a linked group unlinks it.
func TestSCIMGroupLinking(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	local, _ := s.CreateGroup(ctx, &iam.Group{Name: "platform", Members: []string{}})
	if got, total, _ := s.SCIMListGroups(ctx, entra, []iam.SCIMCond{{Attr: "displayname", Value: "platform"}}, 1, 10, true); total != 0 {
		t.Errorf("SCIM finds an unlinked group: %v", got)
	}
	if g, err := s.SCIMCreateGroup(ctx, entra, "Platform", "", nil); err != nil || g.Group.ID == local.ID ||
		!strings.HasPrefix(g.Group.Name, "platform-") {
		t.Fatalf("POST over a local group's name: %+v %v", g, err)
	} else if err := s.DeleteGroup(ctx, g.Group.Name); !errors.Is(err, iam.ErrInUse) {
		t.Fatal(err)
	} else if _, _, err := s.SCIMDeleteGroup(ctx, entra, g.Group.ID); err != nil {
		t.Fatal(err)
	}
	okta := iam.SCIMScope{Provider: "okta", Source: "oidc:okta"}
	og, err := s.SCIMCreateGroup(ctx, okta, "Data Science", "okta-1", nil)
	if err != nil || og.Group.Name != "data-science" || !og.Group.SCIM.Created {
		t.Fatalf("okta's group: %+v %v", og, err)
	}
	if g, err := s.SCIMCreateGroup(ctx, entra, "Data Science", "", nil); err != nil || g.Group.ID == og.Group.ID {
		t.Errorf("entra's group of okta's group's name: %+v %v", g, err)
	}
	if _, err := s.SCIMGetGroup(ctx, entra, og.Group.ID, true); err == nil {
		t.Error("entra reads okta's group")
	}
	if _, err := s.LinkGroupSCIM(ctx, "data-science", iam.GroupSCIM{Provider: "entra", DisplayName: "Data Science"}); err == nil {
		t.Error("an admin linked a group okta created to entra without unlinking it")
	}
	if err := s.DeleteGroup(ctx, "data-science"); !errors.Is(err, iam.ErrInUse) {
		t.Errorf("deleting a SCIM-created group: %v", err)
	}
	if _, err := s.UpdateGroup(ctx, "data-science", &iam.Group{Description: "mine"}); err == nil {
		t.Error("changed the description of a SCIM-created group")
	}

	// The admin links platform: SCIM finds it by displayName, case-insensitively, and manages SCIM members only.
	if _, err := s.LinkGroupSCIM(ctx, "platform", iam.GroupSCIM{Provider: "entra", DisplayName: "Platform Team"}); err != nil {
		t.Fatal(err)
	}
	got, total, err := s.SCIMListGroups(ctx, entra, []iam.SCIMCond{{Attr: "displayname", Value: "platform team"}}, 1, 10, true)
	if err != nil || total != 1 || got[0].Group.ID != local.ID {
		t.Fatalf("linked group: %v %d %v", got, total, err)
	}
	res, _ := s.SCIMCreateUser(ctx, entra, iam.SCIMUser{UserName: "pat@example.com"})
	other, _ := s.SCIMCreateUser(ctx, okta, iam.SCIMUser{UserName: "quinn@example.com"})
	if _, err := s.SCIMUpdateGroup(ctx, entra, local.ID, iam.SCIMGroupChange{Add: []int64{other.User.ID}}); err == nil {
		t.Error("entra added okta's user to a group")
	}
	if _, err := s.SCIMUpdateGroup(ctx, entra, local.ID, iam.SCIMGroupChange{Add: []int64{res.User.ID},
		DisplayName: ptr("Platform Engineering")}); err != nil {
		t.Fatal(err)
	}
	g, _ := s.GetGroup(ctx, "platform")
	if g.Name != "platform" || g.SCIM.DisplayName != "Platform Engineering" || !slices.Equal(g.SCIMMembers, []string{"pat@example.com"}) {
		t.Errorf("after a SCIM rename of a linked group: %+v %+v", g, g.SCIM)
	}
	name, deleted, err := s.SCIMDeleteGroup(ctx, entra, local.ID)
	if err != nil || deleted || name != "platform" {
		t.Fatalf("SCIM DELETE of a linked group: %s %v %v", name, deleted, err)
	}
	g, err = s.GetGroup(ctx, "platform")
	if err != nil || g.SCIM != nil || len(g.SCIMMembers) != 0 {
		t.Errorf("after the SCIM DELETE, platform is %+v %v", g, err)
	}
	// A group SCIM created is deleted by its DELETE.
	if _, deleted, err := s.SCIMDeleteGroup(ctx, okta, og.Group.ID); err != nil || !deleted {
		t.Errorf("SCIM DELETE of its own group: %v %v", deleted, err)
	}
}

func mustGetUser(t *testing.T, s *iam.Store, name string) *iam.User {
	t.Helper()
	u, err := s.GetUser(context.Background(), name)
	if err != nil {
		t.Fatal(err)
	}
	return u
}
