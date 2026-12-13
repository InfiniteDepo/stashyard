// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestIAMGapsMigration: migration 0013 starts each existing API key's known networks with the network of its last
// use, so the first use after the upgrade is not reported as a change; keys with no use or an address that is not
// an IP start empty. It migrates down and up again cleanly.
func TestIAMGapsMigration(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.Empty(t)
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	if err := db.MigrateDown(ctx, pool, discard, 12); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO users (username) VALUES ('kim')`); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `INSERT INTO tokens (user_id, name, hash, hint, last_used_ip)
		SELECT id, n, decode(md5(n), 'hex'), 'sy_x…', ip FROM users,
			(VALUES ('v4', '192.0.2.77'), ('v6', '2001:db8:1:2::9'), ('none', NULL), ('junk', '1.2.3')) v(n, ip)`); err != nil {
		t.Fatal(err)
	}
	if err := db.Migrate(ctx, pool, discard); err != nil {
		t.Fatal(err)
	}
	rows, err := pool.Query(ctx, "SELECT name, known_networks FROM tokens ORDER BY name")
	if err != nil {
		t.Fatal(err)
	}
	got := map[string][]string{}
	for rows.Next() {
		var n string
		var nets []string
		if err := rows.Scan(&n, &nets); err != nil {
			t.Fatal(err)
		}
		got[n] = nets
	}
	for n, want := range map[string][]string{"v4": {"192.0.2.0/24"}, "v6": {"2001:db8:1:2::/64"}, "none": {}, "junk": {}} {
		if !slices.Equal(got[n], want) {
			t.Errorf("%s: known networks = %v, want %v", n, got[n], want)
		}
	}
}
