// SPDX-License-Identifier: Apache-2.0

package iam_test

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

const pw = "correct horse battery"

func newStore(t *testing.T) *iam.Store {
	t.Helper()
	return iam.NewStore(dbtest.New(t), nil)
}

func mustUser(t *testing.T, s *iam.Store, in iam.NewUser) *iam.User {
	t.Helper()
	u, err := s.CreateUser(context.Background(), in)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

// TestLockoutUnderConcurrentGuesses: parallel wrong passwords cannot get more than the allowed attempts.
func TestLockoutUnderConcurrentGuesses(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	mustUser(t, s, iam.NewUser{Username: "target", Password: pw})
	var mu sync.Mutex
	var wg sync.WaitGroup
	counts := map[error]int{}
	for range 60 {
		wg.Go(func() {
			_, err := s.CheckPassword(ctx, "target", "wrong password guess")
			mu.Lock()
			counts[err]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if counts[iam.ErrBadPassword] != 10 || counts[iam.ErrLocked] != 50 {
		t.Errorf("results = %v, want exactly 10 checked guesses and 50 refused", counts)
	}
	if _, err := s.CheckPassword(ctx, "target", pw); !errors.Is(err, iam.ErrLocked) {
		t.Errorf("correct password while locked: %v", err)
	}
}

func TestUsersAndPasswords(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, iam.NewUser{Username: "Alice", DisplayName: "Alice Example", Email: "owner@example.com", Password: pw})
	if u.Username != "alice" || !u.PasswordSet || u.Kind != iam.KindUser || u.Source != iam.SourceLocal {
		t.Errorf("created %+v", u)
	}
	if _, err := s.CreateUser(ctx, iam.NewUser{Username: "alice"}); !errors.Is(err, iam.ErrExists) {
		t.Errorf("duplicate: %v", err)
	}
	for _, bad := range []iam.NewUser{
		{Username: "Bad Name"},
		{Username: "short", Password: "tooshort"},
		{Username: "sa", Kind: iam.KindService},
		{Username: "sa", Kind: iam.KindService, OwnerGroup: "missing"},
		{Username: "x", Kind: "robot"},
		{Username: "y", OwnerGroup: "g"},
		{Username: "z", DisplayName: "line\nbreak"},
	} {
		if _, err := s.CreateUser(ctx, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("CreateUser(%+v) = %v, want invalid", bad, err)
		}
	}

	if _, err := s.CheckPassword(ctx, "alice", pw); err != nil {
		t.Errorf("good password: %v", err)
	}
	if _, err := s.CheckPassword(ctx, "nobody", pw); !errors.Is(err, iam.ErrBadPassword) {
		t.Errorf("unknown user: %v", err)
	}
	for range 10 {
		if _, err := s.CheckPassword(ctx, "alice", "wrong password!"); !errors.Is(err, iam.ErrBadPassword) {
			t.Fatalf("bad password: %v", err)
		}
	}
	if _, err := s.CheckPassword(ctx, "alice", pw); !errors.Is(err, iam.ErrLocked) {
		t.Errorf("after 10 failures the account must lock: %v", err)
	}
	// An admin reset unlocks.
	if _, err := s.SetPassword(ctx, "alice", pw+"!", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CheckPassword(ctx, "alice", pw+"!"); err != nil {
		t.Errorf("after reset: %v", err)
	}

	disabled := true
	u, err := s.UpdateUser(ctx, "alice", iam.UserPatch{Disabled: &disabled})
	if err != nil || !u.Disabled {
		t.Errorf("disable: %v %+v", err, u)
	}
	if n, _ := s.CountAdmins(ctx); n != 0 {
		t.Errorf("admins = %d", n)
	}
	if err := s.DeleteUser(ctx, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := s.GetUser(ctx, "alice"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("deleted: %v", err)
	}
	if err := s.DeleteUser(ctx, "alice"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

func TestGroupsServiceAccountsAndSSOMembership(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	mustUser(t, s, iam.NewUser{Username: "bob"})
	ci, err := s.CreateGroup(ctx, &iam.Group{Name: "ci", Members: []string{"bob"}, ExternalNames: []string{"idp-ci"}})
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(ci.Members, []string{"bob"}) {
		t.Errorf("members = %v", ci.Members)
	}
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "x", Members: []string{"ghost"}}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("unknown member: %v", err)
	}
	sa := mustUser(t, s, iam.NewUser{Username: "deployer", Kind: iam.KindService, OwnerGroup: "ci"})
	if sa.OwnerGroup != "ci" || sa.PasswordSet {
		t.Errorf("service account %+v", sa)
	}
	if err := s.DeleteGroup(ctx, "ci"); !errors.Is(err, iam.ErrInUse) {
		t.Errorf("deleting a group owning service accounts: %v", err)
	}
	yes := true
	if _, err := s.UpdateUser(ctx, "deployer", iam.UserPatch{Admin: &yes}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("service account admin: %v", err)
	}

	// SSO login maps claims to groups, and replaces only SSO memberships at the next login.
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "devs", ExternalNames: []string{"idp-devs"}}); err != nil {
		t.Fatal(err)
	}
	id := iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "sub-1", Username: "Carol@Example.org",
		Email: "owner@example.com", Groups: []string{"idp-devs", "idp-ci", "unmapped"}}
	u, err := s.UpsertExternalUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.Username != "carol@example.org" || !slices.Equal(u.Groups, []string{"ci", "devs"}) {
		t.Errorf("sso user %+v", u)
	}
	ci.Members = []string{"bob", "carol@example.org"}
	if _, err := s.UpdateGroup(ctx, "ci", ci); err != nil {
		t.Fatal(err)
	}
	id.Groups = nil
	id.DisplayName = "Carol"
	u, err = s.UpsertExternalUser(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	if u.DisplayName != "Carol" || !slices.Equal(u.Groups, []string{"ci"}) {
		t.Errorf("after second login %+v (manual membership must stay, sso ones go)", u)
	}
	g, _ := s.GetGroup(ctx, "devs")
	if len(g.SSOMembers) != 0 {
		t.Errorf("devs sso members = %v", g.SSOMembers)
	}
	// Another provider cannot take over an existing username.
	if _, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "saml:other", ExternalID: "x", Username: "bob"}); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("username takeover: %v", err)
	}
}

func TestPolicy(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	dave := mustUser(t, s, iam.NewUser{Username: "dave"})
	erin := mustUser(t, s, iam.NewUser{Username: "erin"})
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "readers", Members: []string{"erin"}}); err != nil {
		t.Fatal(err)
	}
	_, err := s.CreateTarget(ctx, &iam.Target{Name: "libs", Repositories: []string{"libs-*"}, Grants: []iam.Grant{
		{User: "dave", Actions: []iam.Action{iam.Deploy}},
		{Group: "readers", Actions: []iam.Action{iam.Read}},
	}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateTarget(ctx, &iam.Target{Name: "team", Repositories: []string{"shared"}, Paths: []string{"team-a/**"},
		Grants: []iam.Grant{{User: "erin", Actions: []iam.Action{iam.Manage}}}}); err != nil {
		t.Fatal(err)
	}
	for _, bad := range []*iam.Target{
		{Name: "a"},
		{Name: "new", Repositories: []string{"*"}},
		{Name: "b", Repositories: []string{"*"}, Grants: []iam.Grant{{User: "dave", Group: "readers", Actions: []iam.Action{iam.Read}}}},
		{Name: "c", Repositories: []string{"*"}, Grants: []iam.Grant{{User: "dave", Actions: []iam.Action{"fly"}}}},
		{Name: "d", Repositories: []string{"*"}, Grants: []iam.Grant{{User: "ghost", Actions: []iam.Action{iam.Read}}}},
		{Name: "e", Repositories: []string{"*"}, Grants: []iam.Grant{{User: "dave", Actions: []iam.Action{iam.Read}}, {User: "dave", Actions: []iam.Action{iam.Read}}}},
	} {
		if _, err := s.CreateTarget(ctx, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("CreateTarget(%s) = %v, want invalid", bad.Name, err)
		}
	}

	pol, err := s.Policy(ctx)
	if err != nil {
		t.Fatal(err)
	}
	erinGroups, _ := s.GroupIDs(ctx, erin.ID)
	d := iam.Subject{UserID: dave.ID}
	e := iam.Subject{UserID: erin.ID, GroupIDs: erinGroups}
	cases := []struct {
		sub        iam.Subject
		repo, path string
		action     iam.Action
		want       bool
	}{
		{d, "libs-release", "a.jar", iam.Deploy, true},
		{d, "libs-release", "a.jar", iam.Read, true}, // any action implies read
		{d, "libs-release", "a.jar", iam.Delete, false},
		{d, "apps", "a.jar", iam.Read, false},
		{e, "libs-release", "", iam.Read, true},
		{e, "libs-release", "a.jar", iam.Deploy, false},
		{e, "shared", "team-a/x/y.bin", iam.Delete, true}, // manage implies everything
		{e, "shared", "team-b/y.bin", iam.Read, false},
		{e, "shared", "", iam.Read, true}, // repository-level: partly visible
	}
	for _, c := range cases {
		if got := pol.Allowed(c.sub, c.repo, c.path, c.action); got != c.want {
			t.Errorf("Allowed(user %d, %s, %q, %s) = %v, want %v", c.sub.UserID, c.repo, c.path, c.action, got, c.want)
		}
	}
	reasons := pol.Explain(e, map[int64]string{erinGroups[0]: "readers"}, "libs-x")
	if len(reasons) != 1 || reasons[0].Via != "group:readers" || reasons[0].Target != "libs" {
		t.Errorf("explain = %+v", reasons)
	}

	// The cached policy is dropped on change.
	if err := s.DeleteTarget(ctx, "libs"); err != nil {
		t.Fatal(err)
	}
	pol, _ = s.Policy(ctx)
	if pol.Allowed(d, "libs-release", "a.jar", iam.Deploy) {
		t.Error("deleted target still grants")
	}
	// Deleting a user removes their grants.
	if err := s.DeleteUser(ctx, "erin"); err != nil {
		t.Fatal(err)
	}
	tg, _ := s.GetTarget(ctx, "team")
	if len(tg.Grants) != 0 {
		t.Errorf("grants after user delete = %+v", tg.Grants)
	}
}

func TestTokens(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, iam.NewUser{Username: "frank"})
	pol := iam.TokenPolicy{MaxLifetime: 365 * 24 * time.Hour, DefaultLifetime: 30 * 24 * time.Hour}

	secret, tok, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "laptop"}, pol, "api")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(secret, iam.TokenPrefix) || !strings.HasPrefix(secret, strings.TrimSuffix(tok.Hint, "…")) {
		t.Errorf("secret %q hint %q", secret, tok.Hint)
	}
	if tok.ExpiresAt == nil || time.Until(*tok.ExpiresAt) < 29*24*time.Hour || time.Until(*tok.ExpiresAt) > 31*24*time.Hour {
		t.Errorf("default expiry = %v", tok.ExpiresAt)
	}
	got, owner, err := s.ResolveToken(ctx, secret)
	if err != nil || got.ID != tok.ID || owner.Username != "frank" {
		t.Fatalf("resolve: %v", err)
	}
	if _, _, err := s.ResolveToken(ctx, secret+"x"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("wrong secret: %v", err)
	}

	day := iam.Duration(24 * time.Hour)
	past := time.Now().Add(-time.Hour)
	far := time.Now().Add(400 * 24 * time.Hour)
	for _, bad := range []iam.NewToken{
		{Name: ""},
		{Name: "x", NeverExpires: true},
		{Name: "x", ExpiresAt: &past},
		{Name: "x", ExpiresAt: &far},
		{Name: "x", ExpiresIn: &day, NeverExpires: true},
	} {
		if _, _, err := s.CreateToken(ctx, u.ID, bad, pol, "api"); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("CreateToken(%+v) = %v, want invalid", bad, err)
		}
	}
	// A group can extend the maximum for its members, and non-expiring keys can be allowed globally.
	long := iam.Duration(2 * 365 * 24 * time.Hour)
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "robots", Members: []string{"frank"}, TokenMaxLifetime: &long}); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "long", ExpiresAt: &far}, pol, "api"); err != nil {
		t.Errorf("group override: %v", err)
	}
	pol.AllowNonExpiring = true
	_, forever, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "forever", NeverExpires: true}, pol, "api")
	if err != nil || forever.ExpiresAt != nil {
		t.Errorf("non-expiring: %v", err)
	}
	// A child key cannot outlive its parent.
	soon := time.Now().Add(time.Hour)
	if _, _, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "child", ExpiresIn: &day, NotAfter: &soon}, pol, "api"); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("child beyond parent: %v", err)
	}
	_, child, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "child", NotAfter: &soon}, pol, "api")
	if err != nil || child.ExpiresAt.After(soon) {
		t.Errorf("child default capped: %v %v", err, child)
	}

	// Rotation replaces the secret and keeps the lifetime.
	newSecret, rotated, err := s.RotateToken(ctx, tok.ID, pol)
	if err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ResolveToken(ctx, secret); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("old secret after rotation: %v", err)
	}
	if _, _, err := s.ResolveToken(ctx, newSecret); err != nil || rotated.Name != "laptop" {
		t.Errorf("new secret: %v", err)
	}

	if _, err := s.RecordTokenUse(ctx, tok.ID, iam.TokenUse{IP: "192.0.2.10", Network: "192.0.2.0/24", Interval: time.Minute}); err != nil {
		t.Fatal(err)
	}
	list, err := s.ListTokens(ctx, iam.TokenFilter{Owner: "frank", Query: "LAP"})
	if err != nil || len(list) != 1 || list[0].LastUsedIP != "192.0.2.10" || list[0].LastUsedAt == nil {
		t.Errorf("filtered list = %+v %v", list, err)
	}
	expiring, _ := s.ListTokens(ctx, iam.TokenFilter{ExpiringWithin: 2 * time.Hour})
	if len(expiring) != 1 || expiring[0].Name != "child" {
		t.Errorf("expiring within 2h = %+v", expiring)
	}

	// CI keys are short-lived and cannot be rotated.
	_, ciTok, err := s.CreateCIToken(ctx, u.ID, "ci:rule", []string{"libs-*"}, true, 10*time.Minute)
	if err != nil || ciTok.Origin != "ci" || !ciTok.ReadOnly {
		t.Fatalf("ci token: %v %+v", err, ciTok)
	}
	if _, _, err := s.RotateToken(ctx, ciTok.ID, pol); !errors.Is(err, iam.ErrInvalid) {
		t.Errorf("rotate ci token: %v", err)
	}

	if err := s.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ResolveToken(ctx, newSecret); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("revoked: %v", err)
	}
	if err := s.RevokeToken(ctx, tok.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("revoke twice: %v", err)
	}

	// Expired keys stop resolving and are pruned after the keep period.
	exp, expTok, _ := s.CreateCIToken(ctx, u.ID, "ci:old", nil, false, time.Second)
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET expires_at = now() - interval '40 days' WHERE id = $1", expTok.ID); err != nil {
		t.Fatal(err)
	}
	if _, _, err := s.ResolveToken(ctx, exp); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("expired: %v", err)
	}
	if n, err := s.Prune(ctx, 30*24*time.Hour); err != nil || n != 1 {
		t.Errorf("prune = %d, %v", n, err)
	}
}

func TestSessions(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, iam.NewUser{Username: "gina", Password: pw})
	secret, exp, err := s.CreateSession(ctx, u.ID, time.Hour, "192.0.2.1", strings.Repeat("a", 600))
	if err != nil || time.Until(exp) < 59*time.Minute {
		t.Fatal(err, exp)
	}
	if got, err := s.ResolveSession(ctx, secret); err != nil || got.ID != u.ID {
		t.Errorf("resolve: %v", err)
	}
	// Disabling a user ends their sessions; so does a password change.
	yes := true
	if _, err := s.UpdateUser(ctx, "gina", iam.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveSession(ctx, secret); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("session of disabled user: %v", err)
	}
	no := false
	_, _ = s.UpdateUser(ctx, "gina", iam.UserPatch{Disabled: &no})
	secret, _, _ = s.CreateSession(ctx, u.ID, time.Hour, "", "")
	if _, err := s.SetPassword(ctx, "gina", pw+"2", false); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveSession(ctx, secret); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("session after password change: %v", err)
	}
	secret, _, _ = s.CreateSession(ctx, u.ID, time.Hour, "", "")
	if err := s.DeleteSession(ctx, secret); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ResolveSession(ctx, secret); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("deleted session: %v", err)
	}
}

func TestTrustRules(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	mustUser(t, s, iam.NewUser{Username: "builder", Kind: iam.KindService, OwnerGroup: "ci"})
	mustUser(t, s, iam.NewUser{Username: "human"})
	rule := &iam.TrustRule{Name: "main", Issuer: "https://ci.example.org", Audience: "stashyard",
		Claims: map[string]string{"repository": "example-org/*", "ref": "refs/heads/main"}, ServiceAccount: "builder"}
	got, err := s.PutTrustRule(ctx, rule)
	if err != nil {
		t.Fatal(err)
	}
	if got.TokenLifetime != iam.Duration(time.Hour) || got.ServiceAccountID() == 0 {
		t.Errorf("rule %+v", got)
	}
	for _, bad := range []iam.TrustRule{
		{Name: "a", Issuer: "http://ci.example.org", Audience: "x", Claims: map[string]string{"a": "b"}, ServiceAccount: "builder"},
		{Name: "b", Issuer: "https://ci.example.org", Claims: map[string]string{"a": "b"}, ServiceAccount: "builder"},
		{Name: "c", Issuer: "https://ci.example.org", Audience: "x", ServiceAccount: "builder"},
		{Name: "d", Issuer: "https://ci.example.org", Audience: "x", Claims: map[string]string{"a": "b"}, ServiceAccount: "human"},
		{Name: "e", Issuer: "https://ci.example.org", Audience: "x", Claims: map[string]string{"a": "b"}, ServiceAccount: "builder", TokenLifetime: iam.Duration(24 * time.Hour)},
	} {
		if _, err := s.PutTrustRule(ctx, &bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("PutTrustRule(%s) = %v, want invalid", bad.Name, err)
		}
	}
	if !got.MatchClaims(map[string]any{"repository": "example-org/app", "ref": "refs/heads/main"}) {
		t.Error("matching claims rejected")
	}
	for _, claims := range []map[string]any{
		{"repository": "other-org/app", "ref": "refs/heads/main"},
		{"repository": "example-org/app", "ref": "refs/heads/feature"},
		{"repository": "example-org/app"},
		{"repository": "example-org/app", "ref": 42},
	} {
		if got.MatchClaims(claims) {
			t.Errorf("claims %v accepted", claims)
		}
	}
	if rules, _ := s.ListTrustRules(ctx, "https://ci.example.org"); len(rules) != 1 {
		t.Errorf("rules by issuer = %d", len(rules))
	}
	if err := s.DeleteTrustRule(ctx, "main"); err != nil {
		t.Fatal(err)
	}
	if err := s.DeleteTrustRule(ctx, "main"); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("delete twice: %v", err)
	}
}

func TestParseDuration(t *testing.T) {
	for in, want := range map[string]time.Duration{"30d": 30 * 24 * time.Hour, "36h": 36 * time.Hour, "0d": 0} {
		if got, err := iam.ParseDuration(in); err != nil || got != want {
			t.Errorf("ParseDuration(%q) = %v, %v", in, got, err)
		}
	}
	for _, bad := range []string{"d", "1.5d", "-1d", "x", "99999d"} {
		if _, err := iam.ParseDuration(bad); err == nil {
			t.Errorf("ParseDuration(%q) accepted", bad)
		}
	}
}

// TestPolicyNotCachedAcrossInvalidation: a snapshot loaded before an invalidation is not cached after it.
func TestPolicyNotCachedAcrossInvalidation(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	mustUser(t, s, iam.NewUser{Username: "gina", Password: pw})
	iam.SetPolicyHook(func() {
		// An admin change lands while the snapshot is being built.
		iam.SetPolicyHook(nil)
		if _, err := s.CreateTarget(ctx, &iam.Target{Name: "late", Repositories: []string{"libs"},
			Grants: []iam.Grant{{User: "gina", Actions: []iam.Action{iam.Read}}}}); err != nil {
			t.Error(err)
		}
	})
	t.Cleanup(func() { iam.SetPolicyHook(nil) })
	if _, err := s.Policy(ctx); err != nil {
		t.Fatal(err)
	}
	u, _ := s.GetUser(ctx, "gina")
	p, err := s.Policy(ctx)
	if err != nil || !p.Allowed(iam.Subject{UserID: u.ID}, "libs", "", iam.Read) {
		t.Error("stale permission snapshot was cached across an invalidation")
	}
}

// TestDefaultLifetimes covers the precedence of key lifetimes: group values override the global ones, the largest
// group value wins for each of maximum and default separately, an owner group counts for a service account, and
// the default never exceeds the maximum.
func TestDefaultLifetimes(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	days := func(n int) *iam.Duration { d := iam.Duration(time.Duration(n) * 24 * time.Hour); return &d }
	pol := iam.TokenPolicy{MaxLifetime: 365 * 24 * time.Hour, DefaultLifetime: 180 * 24 * time.Hour}
	u := mustUser(t, s, iam.NewUser{Username: "gina"})

	check := func(userID int64, wantMax, wantDef int) {
		t.Helper()
		maxLife, defLife, err := s.Lifetimes(ctx, userID, pol)
		if err != nil {
			t.Fatal(err)
		}
		if maxLife != time.Duration(wantMax)*24*time.Hour || defLife != time.Duration(wantDef)*24*time.Hour {
			t.Errorf("lifetimes = %v, %v; want %dd, %dd", maxLife, defLife, wantMax, wantDef)
		}
		_, tok, err := s.CreateToken(ctx, userID, iam.NewToken{Name: "default"}, pol, iam.OriginAPI)
		if err != nil {
			t.Fatal(err)
		}
		if got := time.Until(*tok.ExpiresAt); got < defLife-time.Minute || got > defLife+time.Minute {
			t.Errorf("default expiry in %v, want %v", got, defLife)
		}
	}
	check(u.ID, 365, 180) // no group: the global values

	// A group's default applies to its members, without changing the maximum.
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "short", Members: []string{"gina"}, TokenDefaultLifetime: days(30)}); err != nil {
		t.Fatal(err)
	}
	check(u.ID, 365, 30)
	// The largest default of the user's groups wins.
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "medium", Members: []string{"gina"}, TokenDefaultLifetime: days(90)}); err != nil {
		t.Fatal(err)
	}
	check(u.ID, 365, 90)
	// A group maximum below the default caps it.
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "capped", Members: []string{"gina"}, TokenMaxLifetime: days(60)}); err != nil {
		t.Fatal(err)
	}
	check(u.ID, 60, 60)
	// A global default above a group maximum is capped too.
	if _, err := s.UpdateGroup(ctx, "short", &iam.Group{Members: []string{}}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.UpdateGroup(ctx, "medium", &iam.Group{Members: []string{}}); err != nil {
		t.Fatal(err)
	}
	check(u.ID, 60, 60)

	// A service account gets its owner group's values.
	if _, err := s.CreateGroup(ctx, &iam.Group{Name: "bots", TokenMaxLifetime: days(30), TokenDefaultLifetime: days(7)}); err != nil {
		t.Fatal(err)
	}
	sa := mustUser(t, s, iam.NewUser{Username: "deploy-bot", Kind: iam.KindService, OwnerGroup: "bots"})
	check(sa.ID, 30, 7)

	// A group's default cannot exceed its own maximum, and must be positive; both round-trip.
	for _, bad := range []*iam.Group{
		{Name: "bad1", TokenMaxLifetime: days(10), TokenDefaultLifetime: days(20)},
		{Name: "bad2", TokenDefaultLifetime: days(0)},
	} {
		if _, err := s.CreateGroup(ctx, bad); !errors.Is(err, iam.ErrInvalid) {
			t.Errorf("CreateGroup(%s) = %v", bad.Name, err)
		}
	}
	g, err := s.GetGroup(ctx, "bots")
	if err != nil || g.TokenDefaultLifetime == nil || *g.TokenDefaultLifetime != *days(7) {
		t.Errorf("bots = %+v, %v", g, err)
	}
}

// TestRecordTokenUse covers key use patterns: the first use seeds the known networks without a change, a new
// network and a long idle period are changes reported once however many nodes see them, and a key remembers its
// last 16 networks.
func TestRecordTokenUse(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u := mustUser(t, s, iam.NewUser{Username: "hal"})
	pol := iam.TokenPolicy{MaxLifetime: 24 * time.Hour, DefaultLifetime: time.Hour}
	_, tok, err := s.CreateToken(ctx, u.ID, iam.NewToken{Name: "k"}, pol, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	use := func(ip, network string, reasons ...string) iam.TokenUseChange {
		t.Helper()
		ch, err := s.RecordTokenUse(ctx, tok.ID, iam.TokenUse{IP: ip, Network: network, Reasons: reasons,
			Interval: time.Minute, IdleAfter: time.Hour})
		if err != nil {
			t.Fatal(err)
		}
		return ch
	}
	// The first use, even when the caller suspects a change, is not one.
	if ch := use("192.0.2.1", "192.0.2.0/24", iam.UseNewNetwork); len(ch.Reasons) != 0 {
		t.Errorf("first use = %+v", ch)
	}
	got, _ := s.GetToken(ctx, tok.ID)
	if !slices.Equal(got.KnownNetworks, []string{"192.0.2.0/24"}) || got.LastUsedIP != "192.0.2.1" {
		t.Errorf("after first use: %+v", got)
	}
	// Several nodes see the same new network at once: exactly one reports it.
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		changes int
	)
	for range 8 {
		wg.Go(func() {
			ch, err := s.RecordTokenUse(ctx, tok.ID, iam.TokenUse{IP: "198.51.100.9", Network: "198.51.100.0/24",
				Reasons: []string{iam.UseNewNetwork}, Interval: time.Minute})
			if err != nil {
				t.Error(err)
				return
			}
			if slices.Contains(ch.Reasons, iam.UseNewNetwork) {
				mu.Lock()
				changes++
				mu.Unlock()
				if ch.LastUsedIP != "192.0.2.1" || !slices.Equal(ch.KnownNetworks, []string{"192.0.2.0/24"}) {
					t.Errorf("change = %+v", ch)
				}
			}
		})
	}
	wg.Wait()
	if changes != 1 {
		t.Errorf("%d nodes reported the new network, want 1", changes)
	}
	// A known network is not a change, whatever the caller expected.
	if ch := use("192.0.2.200", "192.0.2.0/24", iam.UseNewNetwork); len(ch.Reasons) != 0 {
		t.Errorf("known network = %+v", ch)
	}
	// Idle: the first use after IdleAfter is a change, once.
	if _, err := s.Pool().Exec(ctx, "UPDATE tokens SET last_used_at = now() - interval '2 hours' WHERE id = $1", tok.ID); err != nil {
		t.Fatal(err)
	}
	ch := use("192.0.2.1", "192.0.2.0/24", iam.UseIdle)
	if !slices.Equal(ch.Reasons, []string{iam.UseIdle}) || ch.LastUsedAt == nil || time.Since(*ch.LastUsedAt) < 2*time.Hour-time.Minute {
		t.Errorf("idle = %+v", ch)
	}
	if ch := use("192.0.2.1", "192.0.2.0/24", iam.UseIdle); len(ch.Reasons) != 0 {
		t.Errorf("idle again = %+v", ch)
	}
	// An ordinary use writes only after the interval or from another address.
	before, _ := s.GetToken(ctx, tok.ID)
	use("192.0.2.1", "192.0.2.0/24")
	after, _ := s.GetToken(ctx, tok.ID)
	if !after.LastUsedAt.Equal(*before.LastUsedAt) {
		t.Error("an ordinary use within the interval wrote")
	}
	// At most 16 networks, the newest kept.
	for i := range 20 {
		use(fmt.Sprintf("10.0.%d.1", i), fmt.Sprintf("10.0.%d.0/24", i))
	}
	got, _ = s.GetToken(ctx, tok.ID)
	if len(got.KnownNetworks) != 16 || got.KnownNetworks[15] != "10.0.19.0/24" || got.KnownNetworks[0] != "10.0.4.0/24" {
		t.Errorf("known networks = %v", got.KnownNetworks)
	}
	// A revoked key records nothing.
	if err := s.RevokeToken(ctx, tok.ID); err != nil {
		t.Fatal(err)
	}
	if ch := use("203.0.113.1", "203.0.113.0/24", iam.UseNewNetwork); len(ch.Reasons) != 0 {
		t.Errorf("revoked = %+v", ch)
	}
}

// TestRefreshTokenCompareAndSwap: a periodic check rejects a user, or stores the token it rotated, only if the
// token it checked is still the stored one, so a sign-in during the check wins.
func TestRefreshTokenCompareAndSwap(t *testing.T) {
	s := newStore(t)
	ctx := context.Background()
	u, err := s.UpsertExternalUser(ctx, iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "sub-1", Username: "jo"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.PutRefreshToken(ctx, u.ID, "oidc:corp", "sealed-new"); err != nil { // a sign-in stored a new token
		t.Fatal(err)
	}
	if ok, err := s.ReplaceRefreshToken(ctx, u.ID, "sealed-old", "sealed-rotated"); ok || err != nil {
		t.Errorf("replace of a stale token = %v, %v", ok, err)
	}
	if ok, err := s.RejectExternalUserToken(ctx, u.ID, "sealed-old"); ok || err != nil {
		t.Errorf("reject on a stale token = %v, %v", ok, err)
	}
	got, err := s.GetRefreshToken(ctx, u.ID)
	if err != nil || got.Sealed != "sealed-new" {
		t.Errorf("stored = %+v, %v", got, err)
	}
	if u, _ := s.GetUser(ctx, "jo"); u.IdPRejectedAt != nil {
		t.Error("rejected on a stale token")
	}
	if ok, err := s.ReplaceRefreshToken(ctx, u.ID, "sealed-new", "sealed-rotated"); !ok || err != nil {
		t.Errorf("replace = %v, %v", ok, err)
	}
	if ok, err := s.RejectExternalUserToken(ctx, u.ID, "sealed-rotated"); !ok || err != nil {
		t.Errorf("reject = %v, %v", ok, err)
	}
	if u, _ := s.GetUser(ctx, "jo"); u.IdPRejectedAt == nil {
		t.Error("not rejected")
	}
	if _, err := s.GetRefreshToken(ctx, u.ID); !errors.Is(err, iam.ErrNotFound) {
		t.Errorf("token kept after rejection: %v", err)
	}
}
