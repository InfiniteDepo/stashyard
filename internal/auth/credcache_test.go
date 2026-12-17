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
	if err := check("ANN", pw); err != nil {
		t.Fatal("the username in another case:", err)
	}

	for range 2 { // a wrong password is checked in full each time
		if err := check("ann", "wrong password!"); !errors.Is(err, iam.ErrBadPassword) {
			t.Fatal(err)
		}
	}
	if n := full(); n != 4 {
		t.Fatalf("%d full checks, want 4: a failed check was answered from the cache", n)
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
