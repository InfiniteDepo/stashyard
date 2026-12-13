// SPDX-License-Identifier: Apache-2.0

package auth_test

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestKeysOfUsersGoneFromTheIdP: the keys of an SSO user stop working when the provider refuses them or has not
// vouched for them within the inactivity limit, and work again after a sign-in. Local users are not affected.
func TestKeysOfUsersGoneFromTheIdP(t *testing.T) {
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	svc := auth.NewService(store, auth.Options{SessionTTL: time.Hour, SSOInactivityLimit: 30 * 24 * time.Hour})
	ctx := context.Background()
	identity := iam.ExternalIdentity{Source: "oidc:corp", ExternalID: "subject-1", Username: "dana"}
	sso, err := store.UpsertExternalUser(ctx, identity)
	if err != nil {
		t.Fatal(err)
	}
	local, _ := store.CreateUser(ctx, iam.NewUser{Username: "lee", Password: pw})
	ssoKey, _, _ := store.CreateToken(ctx, sso.ID, iam.NewToken{Name: "k"}, pol, "api")
	localKey, _, _ := store.CreateToken(ctx, local.ID, iam.NewToken{Name: "k"}, pol, "api")
	works := func(key string) error {
		t.Helper()
		_, err := svc.Principal(req("GET", bearer(key)...))
		return err
	}
	age := func(user string, days int) {
		t.Helper()
		if _, err := pool.Exec(ctx, `UPDATE users SET created_at = now() - make_interval(days => $2),
			last_login_at = now() - make_interval(days => $2), idp_confirmed_at = now() - make_interval(days => $2)
			WHERE username = $1`, user, days); err != nil {
			t.Fatal(err)
		}
	}

	if err := works(ssoKey); err != nil {
		t.Fatalf("fresh SSO user: %v", err)
	}
	// Not seen by the provider for 31 days: blocked. The local user, as old, is not.
	age("dana", 31)
	age("lee", 31)
	if err := works(ssoKey); !errors.Is(err, auth.ErrUnauthenticated) || !strings.Contains(err.Error(), "30d") {
		t.Errorf("inactive SSO user: %v", err)
	}
	if err := works(localKey); err != nil {
		t.Errorf("inactive local user: %v", err)
	}
	// A provider confirmation (token refresh, directory sync) counts like a sign-in.
	if err := store.ConfirmExternalUsers(ctx, []int64{sso.ID}); err != nil {
		t.Fatal(err)
	}
	if err := works(ssoKey); err != nil {
		t.Errorf("confirmed SSO user: %v", err)
	}
	// Refused by the provider: blocked at once, inactivity or not, until the next sign-in.
	if err := store.RejectExternalUser(ctx, sso.ID); err != nil {
		t.Fatal(err)
	}
	if err := works(ssoKey); !errors.Is(err, auth.ErrUnauthenticated) || !strings.Contains(err.Error(), "no longer confirms") {
		t.Errorf("rejected SSO user: %v", err)
	}
	if _, err := store.UpsertExternalUser(ctx, identity); err != nil {
		t.Fatal(err)
	}
	if err := works(ssoKey); err != nil {
		t.Errorf("after signing in again: %v", err)
	}
	// Without a limit, only a refusal blocks.
	off := auth.NewService(store, auth.Options{SessionTTL: time.Hour})
	age("dana", 400)
	if _, err := off.Principal(req("GET", bearer(ssoKey)...)); err != nil {
		t.Errorf("no limit: %v", err)
	}
}
