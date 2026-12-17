// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"fmt"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

func withJSON(hdr map[string]string) map[string]string {
	out := map[string]string{"Content-Type": "application/json"}
	for k, v := range hdr {
		out[k] = v
	}
	return out
}

func retryAfter(t *testing.T, r resp) {
	t.Helper()
	if s, err := strconv.Atoi(r.hdr.Get("Retry-After")); err != nil || s < 1 {
		t.Errorf("%d without a Retry-After: %q", r.code, r.hdr.Get("Retry-After"))
	}
}

// TestFailedPasswordLimit: a client address that fails too many password checks is refused before any more are
// made, whichever username and path it tries; API keys still work from it.
func TestFailedPasswordLimit(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxWait: 5 * time.Second}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	session := cookieHdr(login(t, b, "erin", userPW), true)
	var key struct{ Secret string }
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"ci"}`, session).json(t, &key)

	loginAs := func(user, pw string, extra map[string]string) resp {
		hdr := map[string]string{"Content-Type": "application/json"}
		for k, v := range extra {
			hdr[k] = v
		}
		return do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(fmt.Sprintf(`{"username":%q,"password":%q}`, user, pw)), hdr)
	}
	for range 3 {
		if r := loginAs("erin", "wrong password!", nil); r.code != 401 {
			t.Fatalf("a failed sign-in: %d %s", r.code, r.body)
		}
	}
	for name, r := range map[string]resp{
		"unknown user":   loginAs("nobody", "wrong password!", nil),
		"right password": loginAs("erin", userPW, nil),
		// X-Forwarded-For is not trusted unless server.trustProxyHeaders is on.
		"forwarded for": loginAs("erin", userPW, map[string]string{"X-Forwarded-For": "203.0.113.9"}),
		"basic auth": do(t, "GET", b+"/api/v1/auth/me", nil,
			map[string]string{"Authorization": "Basic " + basic("erin", userPW)}),
		"docker token": do(t, "GET", b+"/v2/token?service=stashyard", nil,
			map[string]string{"Authorization": "Basic " + basic("erin", userPW)}),
		"own password": do(t, "POST", b+"/api/v1/auth/password",
			strings.NewReader(`{"current":"`+userPW+`","new":"another password 2"}`), withJSON(session)),
	} {
		if r.code != 429 {
			t.Errorf("%s: %d %s, want 429", name, r.code, r.body)
			continue
		}
		retryAfter(t, r)
		if name == "docker token" && !strings.Contains(string(r.body), `"TOOMANYREQUESTS"`) {
			t.Errorf("docker token: %s, want the registry error code TOOMANYREQUESTS", r.body)
		}
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", bearerOf(key.Secret))
}

// TestFailedPasswordBurst: failed sign-ins sent at once overshoot the address's budget by less than its cap on
// checks at once; sign-ins that succeed take nothing from it.
func TestFailedPasswordBurst(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{FailuresPerMinute: 1, FailureBurst: 3, MaxPerAddress: 2,
			MaxWait: 5 * time.Second}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	for range 5 {
		mustDo(t, 200, "POST", b+"/api/v1/auth/login", `{"username":"erin","password":"`+userPW+`"}`, jsonCT)
	}
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 20 {
		wg.Go(func() {
			r := do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(`{"username":"erin","password":"wrong password!"}`), jsonCT)
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[401] < 3 || codes[401] > 4 || codes[401]+codes[429] != 20 {
		t.Fatalf("20 failed sign-ins at once with a burst of 3, 2 at a time: %v", codes)
	}
}

// TestPasswordChecksPerAddress: one address cannot run more than its own cap of password checks at once; past a
// short wait for a place, it is answered 429.
func TestPasswordChecksPerAddress(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{MaxConcurrent: 16, MaxPerAddress: 1, MaxWait: time.Millisecond}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	codes := map[int]int{}
	for round := 0; round < 5 && codes[429] == 0; round++ { // bcrypt is slow enough for 8 at once to overlap
		var mu sync.Mutex
		var wg sync.WaitGroup
		for range 8 {
			wg.Go(func() {
				r := do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(`{"username":"erin","password":"`+userPW+`"}`), jsonCT)
				if r.code == 429 {
					retryAfter(t, r)
				}
				mu.Lock()
				codes[r.code]++
				mu.Unlock()
			})
		}
		wg.Wait()
	}
	if codes[429] == 0 || codes[200] == 0 || len(codes) != 2 {
		t.Fatalf("sign-ins at once from one address capped at 1: %v", codes)
	}
}

// TestParallelBasicAuth: with the default limits, a build tool's parallel downloads, each sending the right
// password with Basic authentication, all succeed from one address: past the per-address cap they wait their turn.
func TestParallelBasicAuth(t *testing.T) {
	b := clusterWith(t, 1, func(*config.Config) {})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 16 {
		wg.Go(func() {
			r := do(t, "GET", b+"/api/v1/auth/me", nil, map[string]string{"Authorization": "Basic " + basic("erin", userPW)})
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[200] != 16 {
		t.Fatalf("16 Basic-auth requests at once from one address: %v, want all 200", codes)
	}
}

// TestPasswordCacheAcrossNodes: a password remembered on both nodes stops working on both as soon as it is changed
// or its user disabled on one of them.
func TestPasswordCacheAcrossNodes(t *testing.T) {
	nodes := clusterWith(t, 2, func(*config.Config) {})
	a, b := nodes[0].url, nodes[1].url
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	basicAs := func(pw string) map[string]string {
		return map[string]string{"Authorization": "Basic " + basic("erin", pw)}
	}
	for _, n := range []string{a, b, a, b} { // remembered on both
		mustDo(t, 200, "GET", n+"/api/v1/auth/me", "", basicAs(userPW))
	}
	const newPW = "a different password 7"
	mustDo(t, 204, "PUT", a+"/api/v1/users/erin/password", `{"password":"`+newPW+`","revokeKeys":false}`, admin)
	for _, n := range []string{b, a} {
		mustDo(t, 401, "GET", n+"/api/v1/auth/me", "", basicAs(userPW))
		mustDo(t, 200, "GET", n+"/api/v1/auth/me", "", basicAs(newPW))
	}
	mustDo(t, 200, "PATCH", a+"/api/v1/users/erin", `{"disabled":true}`, admin)
	for _, n := range []string{b, a} {
		mustDo(t, 401, "GET", n+"/api/v1/auth/me", "", basicAs(newPW))
	}
}

// TestPasswordCheckCap: password checks beyond what the node runs at once wait briefly, then answer 503.
func TestPasswordCheckCap(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Auth.PasswordChecks = config.PasswordChecks{MaxConcurrent: 1, MaxWait: time.Millisecond}
	})[0].url
	mustDo(t, 201, "POST", b+"/api/v1/users", `{"username":"erin","password":"`+userPW+`"}`, admin)
	var mu sync.Mutex
	codes := map[int]int{}
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			r := do(t, "POST", b+"/api/v1/auth/login", strings.NewReader(`{"username":"erin","password":"`+userPW+`"}`), jsonCT)
			if r.code == 503 {
				retryAfter(t, r)
			}
			mu.Lock()
			codes[r.code]++
			mu.Unlock()
		})
	}
	wg.Wait()
	if codes[503] == 0 || codes[200] == 0 || codes[200]+codes[503] != 8 {
		t.Fatalf("8 sign-ins at once with one check at a time: %v", codes)
	}
}

// TestRequestRate: server.requestRate limits each address; the health probes are never limited.
func TestRequestRate(t *testing.T) {
	b := clusterWith(t, 1, func(c *config.Config) {
		c.Server.RequestRate = config.RequestRate{PerSecond: 1, Burst: 3}
	})[0].url
	codes := []int{}
	for range 5 {
		codes = append(codes, do(t, "GET", b+"/api/v1/system/info", nil, nil).code)
	}
	if codes[0] != 200 || codes[2] != 200 || codes[4] != 429 {
		t.Fatalf("5 requests with a burst of 3: %v", codes)
	}
	retryAfter(t, do(t, "GET", b+"/api/v1/system/info", nil, nil))
	for range 5 {
		mustDo(t, 200, "GET", b+"/healthz", "", nil)
	}
}
