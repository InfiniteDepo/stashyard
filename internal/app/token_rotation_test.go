// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"testing"
	"time"
)

// TestKeyRotationAndServiceAccountKeys: a key rotating itself keeps its expiry, while a rotation from a session
// renews it; a key limited to repositories or read-only cannot create a service account's keys.
func TestKeyRotationAndServiceAccountKeys(t *testing.T) {
	nd := cluster(t, 1)[0]
	u := nd.url
	createRepo(t, u, `{"name":"libs","format":"generic","kind":"local"}`)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	quickPasswords(t, nd, "erin")
	mustDo(t, 201, "POST", u+"/api/v1/groups", `{"name":"team-a","members":["erin"]}`, admin)
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"builder","kind":"service","ownerGroup":"team-a"}`, admin)
	session := cookieHdr(login(t, u, "erin", userPW), true)

	type key struct {
		ID        int64
		Secret    string
		ExpiresAt *time.Time
	}
	create := func(body string, hdr map[string]string) key {
		t.Helper()
		var k key
		mustDo(t, 201, "POST", u+"/api/v1/tokens", body, hdr).json(t, &k)
		if k.ExpiresAt == nil {
			t.Fatalf("key %s has no expiry", body)
		}
		return k
	}
	rotate := func(k key, hdr map[string]string) key {
		t.Helper()
		var out key
		mustDo(t, 200, "POST", fmt.Sprintf("%s/api/v1/tokens/%d/rotate", u, k.ID), "", hdr).json(t, &out)
		return out
	}

	// A key rotating itself keeps its expiry, whether unrestricted or limited to repositories.
	for _, body := range []string{`{"name":"self","expiresIn":"10d"}`,
		`{"name":"scoped-self","expiresIn":"10d","repositories":["libs"]}`} {
		k := create(body, session)
		r := rotate(k, bearerOf(k.Secret))
		if r.Secret == k.Secret || !r.ExpiresAt.Equal(*k.ExpiresAt) {
			t.Errorf("%s rotated by itself: expiry %v, was %v", body, r.ExpiresAt, k.ExpiresAt)
		}
		mustDo(t, 401, "GET", u+"/api/v1/auth/me", "", bearerOf(k.Secret))
		mustDo(t, 200, "GET", u+"/api/v1/auth/me", "", bearerOf(r.Secret))
	}

	// A session (or another key) renews the expiry for the same lifetime.
	k := create(`{"name":"renewed","expiresIn":"10d"}`, session)
	_, err := nd.app.Pool.Exec(t.Context(), `UPDATE tokens SET created_at = created_at - interval '5 days',
		expires_at = expires_at - interval '5 days' WHERE id = $1`, k.ID)
	if err != nil {
		t.Fatal(err)
	}
	if r := rotate(k, session); time.Until(*r.ExpiresAt) < 9*24*time.Hour {
		t.Errorf("rotated from a session, the key expires at %v", r.ExpiresAt)
	}
	other := create(`{"name":"other","expiresIn":"10d"}`, session)
	k2 := create(`{"name":"renewed-by-key","expiresIn":"10d"}`, session)
	if _, err := nd.app.Pool.Exec(t.Context(), `UPDATE tokens SET created_at = created_at - interval '5 days',
		expires_at = expires_at - interval '5 days' WHERE id = $1`, k2.ID); err != nil {
		t.Fatal(err)
	}
	if r := rotate(k2, bearerOf(other.Secret)); time.Until(*r.ExpiresAt) < 9*24*time.Hour {
		t.Errorf("rotated by another key, the key expires at %v", r.ExpiresAt)
	}

	// A key rotating another key gives it no later expiry than its own: a child key cannot renew its parent.
	parent := create(`{"name":"parent","expiresIn":"10d"}`, session)
	child := create(`{"name":"child","expiresIn":"2d"}`, bearerOf(parent.Secret))
	if r := rotate(parent, bearerOf(child.Secret)); r.ExpiresAt.After(*child.ExpiresAt) {
		t.Errorf("rotated by its child, the parent expires at %v, after the child (%v)", r.ExpiresAt, child.ExpiresAt)
	}

	// Service account keys: a session or an unrestricted key may create them; a scoped or read-only key may not.
	sa := `{"name":"pipeline","serviceAccount":"builder"}`
	create(sa, session)
	create(sa, bearerOf(other.Secret))
	scoped := create(`{"name":"scoped","repositories":["libs"]}`, session)
	readOnly := create(`{"name":"read-only","readOnly":true}`, session)
	mustDo(t, 403, "POST", u+"/api/v1/tokens", sa, bearerOf(scoped.Secret))
	mustDo(t, 403, "POST", u+"/api/v1/tokens", sa, bearerOf(readOnly.Secret))
	mustDo(t, 403, "POST", u+"/api/v1/tokens", `{"name":"pipeline","serviceAccount":"builder","repositories":["libs"]}`,
		bearerOf(scoped.Secret))
	// Their own keys stay possible, within their limits.
	create(`{"name":"child"}`, bearerOf(scoped.Secret))
	create(`{"name":"child"}`, bearerOf(readOnly.Secret))
}
