// SPDX-License-Identifier: Apache-2.0

//go:build ha

package ha

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"testing"
)

// TestDisableUserAcrossNodes: disabling a user on one node stops their API key and their portal session on the
// other node at once (requirements §7.1), with no cache to wait out. Enabling them again brings the key back; the
// session stays ended, so they sign in again.
func TestDisableUserAcrossNodes(t *testing.T) {
	user := unique("disable")
	const password = "ha disable test password"
	if code, b := do(t, "POST", node1+"/api/v1/users", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)), admin); code != 201 {
		t.Fatalf("create user: %d %s", code, b)
	}
	defer do(t, "DELETE", node1+"/api/v1/users/"+user, nil, admin)

	// A portal session, signed in on node 2.
	req, err := http.NewRequest(http.MethodPost, node2+"/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, password)))
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", "application/json")
	res, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	var session *http.Cookie
	for _, c := range res.Cookies() {
		if c.Name == "stashyard_session" {
			session = c
		}
	}
	if res.StatusCode != http.StatusOK || session == nil {
		t.Fatalf("sign-in on node 2: %d, cookies %v", res.StatusCode, res.Cookies())
	}
	cookie := map[string]string{"Cookie": session.Name + "=" + session.Value}

	// An API key, created on node 2 with that session.
	code, b := do(t, "POST", node2+"/api/v1/tokens", strings.NewReader(`{"name":"ha-disable","expiresIn":"1d"}`),
		map[string]string{"Cookie": cookie["Cookie"], "X-Stashyard-Request": "1", "Content-Type": "application/json"})
	var key struct{ Secret string }
	if code != 201 || json.Unmarshal(b, &key) != nil || key.Secret == "" {
		t.Fatalf("create key on node 2: %d %s", code, b)
	}
	bearer := map[string]string{"Authorization": "Bearer " + key.Secret}

	check := func(wantKey, wantSession int, when string) {
		t.Helper()
		if code, b := do(t, "GET", node2+"/api/v1/auth/me", nil, bearer); code != wantKey {
			t.Errorf("%s: API key on node 2 = %d %s, want %d", when, code, b, wantKey)
		}
		if code, b := do(t, "GET", node2+"/api/v1/auth/me", nil, cookie); code != wantSession {
			t.Errorf("%s: portal session on node 2 = %d %s, want %d", when, code, b, wantSession)
		}
	}
	check(200, 200, "before disabling")
	// Disable on node 1; the very next requests on node 2 are refused.
	if code, b := do(t, "PATCH", node1+"/api/v1/users/"+user, strings.NewReader(`{"disabled":true}`), admin); code != 200 {
		t.Fatalf("disable on node 1: %d %s", code, b)
	}
	check(401, 401, "right after disabling on node 1")
	if code, b := do(t, "PATCH", node1+"/api/v1/users/"+user, strings.NewReader(`{"disabled":false}`), admin); code != 200 {
		t.Fatalf("enable on node 1: %d %s", code, b)
	}
	check(200, 401, "after enabling again")
}
