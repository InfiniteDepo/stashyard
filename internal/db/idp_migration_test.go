// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestIdPChecksMigrationGrace: migration 0008 starts the SSO inactivity limit from the upgrade for existing SSO
// and LDAP users, so none of their API keys stop at once; local users are left alone.
func TestIdPChecksMigrationGrace(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 7); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (username, source, external_id, last_login_at)
		VALUES ('dana', 'oidc:corp', 'subject-1', now() - interval '400 days'), ('lee', 'local', NULL, NULL)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	var sso, local bool
	if err := pool.QueryRow(ctx, `SELECT
		(SELECT idp_confirmed_at > now() - interval '1 minute' FROM users WHERE username = 'dana'),
		(SELECT idp_confirmed_at IS NULL FROM users WHERE username = 'lee')`).Scan(&sso, &local); err != nil {
		t.Fatal(err)
	}
	if !sso || !local {
		t.Errorf("after the upgrade: SSO user confirmed now = %v, local user untouched = %v", sso, local)
	}
}
