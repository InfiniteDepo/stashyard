// SPDX-License-Identifier: Apache-2.0

package auth_test

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestPasswordCache: a remembered password check skips bcrypt, but a user given a new password, disabled, locked or
// deleted is refused at once, and a failed check is never remembered.
func TestPasswordCache(t *testing.T) {
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	svc := auth.NewService(store, auth.Options{PasswordCacheTTL: time.Minute, PasswordCacheSize: 100})
	ctx := context.Background()
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ann", Password: pw}); err != nil {
		t.Fatal(err)
	}
	check := func(user, password string) error {
		_, _, err := svc.CheckPassword(ctx, "192.0.2.1", user, password)
		return err
	}
	full := func() int64 { return svc.FullPasswordChecks() }

	if err := check("ann", pw); err != nil || full() != 1 {
		t.Fatalf("first check: %v, %d full checks", err, full())
	}
	for range 5 {
		if err := check("ann", pw); err != nil {
			t.Fatal(err)
		}
	}
	if full() != 1 {
		t.Fatalf("%d full checks for 6 sign-ins, want 1: the cache was not used", full())
	}
	if err := check("ANN", pw); err != nil || full() != 1 {
		t.Fatalf("the username in another case: %v, %d full checks, want the same entry", err, full())
	}

	for range 2 { // a wrong password is checked in full each time
		if err := check("ann", "wrong password!"); !errors.Is(err, iam.ErrBadPassword) {
			t.Fatal(err)
		}
	}
	if n := full(); n != 3 {
		t.Fatalf("%d full checks, want 3: a failed check was answered from the cache", n)
	}

	const newPW = "a new password 9"
	if _, err := store.SetPassword(ctx, "ann", newPW, false); err != nil {
		t.Fatal(err)
	}
	if err := check("ann", pw); !errors.Is(err, iam.ErrBadPassword) {
		t.Fatalf("old password after a change: %v", err)
	}
	if err := check("ann", newPW); err != nil {
		t.Fatal(err)
	}

	disabled := true
	if _, err := store.UpdateUser(ctx, "ann", iam.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}
	before := full()
	if u, _, err := svc.CheckPassword(ctx, "192.0.2.1", "ann", newPW); err == nil && !u.Disabled {
		t.Fatal("a disabled user was signed in from the cache")
	}
	if full() == before {
		t.Fatal("a disabled user's cached check was used")
	}
	enabled := false
	if _, err := store.UpdateUser(ctx, "ann", iam.UserPatch{Disabled: &enabled}); err != nil {
		t.Fatal(err)
	}

	if err := check("ann", newPW); err != nil { // remembered again
		t.Fatal(err)
	}
	for range 10 { // lock the account by guessing on the store directly
		_, _ = store.CheckPassword(ctx, "ann", "guess 1234567")
	}
	if err := check("ann", newPW); !errors.Is(err, iam.ErrLocked) {
		t.Fatalf("locked user: %v, want ErrLocked", err)
	}

	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "bob", Password: pw}); err != nil {
		t.Fatal(err)
	}
	if err := check("bob", pw); err != nil {
		t.Fatal(err)
	}
	if err := store.DeleteUser(ctx, "bob"); err != nil {
		t.Fatal(err)
	}
	if err := check("bob", pw); err == nil {
		t.Fatal("a deleted user signed in from the cache")
	}

	svc.ForgetPasswords()
	before = full()
	_ = check("ann", newPW)
	if full() != before+1 {
		t.Fatal("ForgetPasswords kept entries")
	}
}

func TestPasswordCacheOff(t *testing.T) {
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	svc := auth.NewService(store, auth.Options{})
	ctx := context.Background()
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ann", Password: pw}); err != nil {
		t.Fatal(err)
	}
	for range 3 {
		if _, _, err := svc.CheckPassword(ctx, "192.0.2.1", "ann", pw); err != nil {
			t.Fatal(err)
		}
	}
	if n := svc.FullPasswordChecks(); n != 3 {
		t.Fatalf("%d full checks with the cache off, want 3", n)
	}
}

// TestPasswordCacheConcurrent: the same credentials sent many times at once are checked in full once.
func TestPasswordCacheConcurrent(t *testing.T) {
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	svc := auth.NewService(store, auth.Options{PasswordCacheTTL: time.Minute, PasswordCacheSize: 100,
		PasswordChecks: 1, PasswordChecksPerAddress: 1})
	ctx := context.Background()
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ann", Password: pw}); err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for range 32 {
		wg.Go(func() {
			_, _, err := svc.CheckPassword(ctx, "192.0.2.1", "ann", pw)
			errs <- err
		})
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	if n := svc.FullPasswordChecks(); n != 1 {
		t.Fatalf("%d full checks for 32 sign-ins at once, want 1", n)
	}
}

// fakeDirectory signs in the users it holds.
type fakeDirectory struct {
	mu    sync.Mutex
	users map[string]string // username: password
}

func (d *fakeDirectory) Authenticate(_ context.Context, username, password string) (iam.ExternalIdentity, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if pw, ok := d.users[username]; !ok || pw != password {
		return iam.ExternalIdentity{}, iam.ErrBadPassword
	}
	return iam.ExternalIdentity{Source: "ldap", ExternalID: "uid=" + username, Username: username}, nil
}

// TestPasswordCacheDirectory: a directory user's check is remembered only for the directory cache's minute, so a
// disable in the directory takes effect then; directory sign-ins and other user changes leave local users' entries.
func TestPasswordCacheDirectory(t *testing.T) {
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	dir := &fakeDirectory{users: map[string]string{"dora": pw}}
	svc := auth.NewService(store, auth.Options{Directory: dir, PasswordCacheTTL: 5 * time.Minute,
		PasswordCacheSize: 100})
	now := time.Now()
	svc.SetNow(func() time.Time { return now })
	ctx := context.Background()
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ann", Password: pw}); err != nil {
		t.Fatal(err)
	}
	check := func(user string) error {
		_, _, err := svc.CheckPassword(ctx, "192.0.2.1", user, pw)
		return err
	}
	for _, u := range []string{"ann", "dora", "ann", "dora"} {
		if err := check(u); err != nil {
			t.Fatal(u, err)
		}
	}
	if n := svc.FullPasswordChecks(); n != 2 {
		t.Fatalf("%d full checks, want 2", n)
	}
	// Changes elsewhere in the store (a group, another directory user's sign-in) keep ann's entry.
	if _, err := store.CreateGroup(ctx, &iam.Group{Name: "builders"}); err != nil {
		t.Fatal(err)
	}
	dir.mu.Lock()
	dir.users["dora"] = "changed in the directory"
	dir.mu.Unlock()
	if err := check("dora"); err != nil { // within the minute: still remembered
		t.Fatal(err)
	}
	now = now.Add(time.Minute + time.Second)
	if err := check("dora"); !errors.Is(err, iam.ErrBadPassword) {
		t.Fatalf("a directory password change after a minute: %v", err)
	}
	before := svc.FullPasswordChecks()
	if err := check("ann"); err != nil || svc.FullPasswordChecks() != before {
		t.Fatalf("ann's entry was dropped: %v, %d full checks", err, svc.FullPasswordChecks()-before)
	}
}
