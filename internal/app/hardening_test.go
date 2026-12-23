// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

// TestBootstrapTokenFailureLimit: wrong bearer secrets that could only be the bootstrap token count against the
// address's budget of failed token checks; past it they are refused with 429. API keys and passwords still work
// from the address.
func TestBootstrapTokenFailureLimit(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxWait: 5 * time.Second}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	var key struct{ Secret string }
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"ci"}`, cookieHdr(login(t, b, "erin", userPW), true)).json(t, &key)
	for i := range 3 {
		if r := do(t, "GET", b+"/api/v1/auth/me", nil, bearerOf(fmt.Sprintf("wrong-bootstrap-%d", i))); r.code != 401 {
			t.Fatalf("wrong bearer %d: %d %s", i+1, r.code, r.body)
		}
	}
	r := do(t, "GET", b+"/api/v1/auth/me", nil, bearerOf("wrong-bootstrap-3"))
	if r.code != 429 {
		t.Fatalf("4th wrong bearer: %d %s, want 429", r.code, r.body)
	}
	retryAfter(t, r)
	if r := do(t, "GET", b+"/api/v1/auth/me", nil, map[string]string{"Authorization": "wrong-bare-key"}); r.code != 429 {
		t.Errorf("a bare secret past the budget: %d %s, want 429", r.code, r.body)
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", bearerOf(key.Secret))
	// The token budget is not the password budget: the right password still signs in from the address.
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
}

// TestJunkBearersKeepPasswords: junk bearer secrets from an address, such as a stale token in a CI job, never stop
// password sign-ins from it.
func TestJunkBearersKeepPasswords(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxWait: 5 * time.Second}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	for i := range 20 {
		_ = do(t, "GET", b+"/api/v1/auth/me", nil, bearerOf(fmt.Sprintf("stale-token-%d", i)))
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
	login(t, b, "erin", userPW)
}

// TestSecureCookiesUpperCaseScheme: an https public URL in upper case still makes the session cookie Secure.
func TestSecureCookiesUpperCaseScheme(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) { c.Server.PublicURL = "HTTPS://registry.example.org" })[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	if c := login(t, b, "erin", userPW); !c.Secure {
		t.Errorf("session cookie %+v is not Secure", c)
	}
}

// TestFailedSignInLongUsername: a huge username in a failed sign-in is refused, and only a bounded copy of it
// reaches the audit log.
func TestFailedSignInLongUsername(t *testing.T) {
	b := cluster(t, 1)[0].url
	long := strings.Repeat("é", 50*1024) // 100 KB, two bytes a rune
	for name, r := range map[string]resp{
		"login": do(t, "POST", b+"/api/v1/auth/login",
			strings.NewReader(fmt.Sprintf(`{"username":%q,"password":"wrong password!"}`, long)), jsonCT),
		"basic": do(t, "GET", b+"/api/v1/auth/me", nil,
			map[string]string{"Authorization": "Basic " + basic(long, "wrong password!")}),
	} {
		if r.code != 401 {
			t.Errorf("%s: %d %s, want 401", name, r.code, r.body)
		}
	}
	var log struct {
		Entries []struct {
			Actor, Action, Target string
			Success               bool
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/audit?action=login&limit=100", "", admin).json(t, &log)
	n := 0
	for _, e := range log.Entries {
		if e.Action != "login" || e.Success {
			continue
		}
		n++
		if len(e.Actor) > 256 || len(e.Target) > 256 || !strings.HasPrefix(e.Actor, "éé") || !strings.HasSuffix(e.Actor, "…") {
			t.Errorf("audit entry with a %d-byte actor and a %d-byte target", len(e.Actor), len(e.Target))
		}
	}
	if n != 2 {
		t.Errorf("%d failed login entries, want 2", n)
	}
}

// TestLockedAccountSameAnswer: once an account is locked, its sign-ins get the same answer as those of a username
// that does not exist.
func TestLockedAccountSameAnswer(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 600, FailureBurst: 100, MaxWait: 5 * time.Second}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	last := func(user string) resp {
		var r resp
		for range 11 {
			r = do(t, "POST", b+"/api/v1/auth/login",
				strings.NewReader(fmt.Sprintf(`{"username":%q,"password":"wrong password!"}`, user)), jsonCT)
		}
		return r
	}
	existing, missing := last("erin"), last("nobody")
	if existing.code != 401 || missing.code != 401 || string(existing.body) != string(missing.body) {
		t.Errorf("locked account: %d %s; missing user: %d %s", existing.code, existing.body, missing.code, missing.body)
	}
	// Basic auth answers the same way.
	be := do(t, "GET", b+"/api/v1/auth/me", nil, map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
	bm := do(t, "GET", b+"/api/v1/auth/me", nil, map[string]string{"Authorization": "Basic " + basic("nobody", userPW)})
	if be.code != 401 || string(be.body) != string(bm.body) {
		t.Errorf("basic, locked account: %d %s; missing user: %d %s", be.code, be.body, bm.code, bm.body)
	}
	// The audit log still says the account was locked.
	r := mustDo(t, 200, "GET", b+"/api/v1/audit?action=login&limit=100", "", admin)
	if !strings.Contains(string(r.body), "locked") {
		t.Errorf("the audit log does not record the lockout: %s", r.body)
	}
}

// TestCITokenFailureLimit: invalid CI tokens count against the address's budget of failed token checks.
func TestCITokenFailureLimit(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxWait: 5 * time.Second}
	})[0].url
	exchange := func() resp {
		return do(t, "POST", b+"/api/v1/auth/ci/token", strings.NewReader(`{"token":"not-a-jwt"}`), jsonCT)
	}
	for i := range 3 {
		if r := exchange(); r.code != 401 {
			t.Fatalf("garbage token %d: %d %s", i+1, r.code, r.body)
		}
	}
	r := exchange()
	if r.code != 429 {
		t.Fatalf("garbage token past the budget: %d %s, want 429", r.code, r.body)
	}
	retryAfter(t, r)
}

// TestPasswordFailuresKeepCIExchange: failed passwords from an address do not refuse its CI token exchanges.
func TestPasswordFailuresKeepCIExchange(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxWait: 5 * time.Second}
	})[0].url
	for range 4 {
		_ = do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(`{"username":"nobody","password":"wrong password!"}`), jsonCT)
	}
	if r := do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(`{"username":"nobody","password":"wrong password!"}`), jsonCT); r.code != 429 {
		t.Fatalf("password budget not spent: %d %s", r.code, r.body)
	}
	if r := do(t, "POST", b+"/api/v1/auth/ci/token", strings.NewReader(`{"token":"not-a-jwt"}`), jsonCT); r.code != 401 {
		t.Errorf("CI exchange after failed passwords: %d %s, want 401", r.code, r.body)
	}
}

// TestNoStoreAPIResponses: API responses, keys among them, are not cached.
func TestNoStoreAPIResponses(t *testing.T) {
	b := cluster(t, 1)[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	session := cookieHdr(login(t, b, "erin", userPW), true)
	for name, r := range map[string]resp{
		"me":     mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", session),
		"tokens": mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"ci"}`, withJSON(session)),
	} {
		if got := r.hdr.Get("Cache-Control"); got != "no-store" {
			t.Errorf("%s: Cache-Control = %q, want no-store", name, got)
		}
	}
}
