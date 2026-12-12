// SPDX-License-Identifier: Apache-2.0

package db_test

import (
	"context"
	"net/url"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/azuretest"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// TestEntraAuth connects with a password that comes from an Entra token, as Azure Database for PostgreSQL
// expects: the fake authority issues the test server's password as the token, and the URL has no password.
func TestEntraAuth(t *testing.T) {
	u, err := url.Parse(dbtest.URL(t))
	if err != nil {
		t.Fatal(err)
	}
	password, _ := u.User.Password()
	u.User = url.User(u.User.Username())
	auth := azuretest.NewAuthority(t)
	auth.Token = password
	ctx := context.Background()

	pool, err := db.Open(ctx, db.Config{URL: u.String(), EntraAuth: true, Credential: auth.Credential(t)})
	if err != nil {
		t.Fatal(err)
	}
	// Every new connection asks for a token (the credential caches it): open several.
	conns := make([]interface{ Release() }, 0, 3)
	for range 3 {
		c, err := pool.Acquire(ctx)
		if err != nil {
			t.Fatal(err)
		}
		conns = append(conns, c)
	}
	for _, c := range conns {
		c.Release()
	}
	pool.Close()
	if !slices.ContainsFunc(auth.Scopes(), func(s string) bool { return strings.HasPrefix(s, db.EntraScope) }) {
		t.Errorf("token scopes = %v, want %s", auth.Scopes(), db.EntraScope)
	}

	// A token the server does not accept fails the connection.
	auth.Token = "not-the-password"
	if pool, err := db.Open(ctx, db.Config{URL: u.String(), EntraAuth: true, Credential: auth.Credential(t)}); err == nil {
		pool.Close()
		t.Error("connected with a wrong token")
	}
}
