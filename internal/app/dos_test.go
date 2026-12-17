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
	var key struct{ Secret string }
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"ci"}`, cookieHdr(login(t, b, "erin", userPW), true)).json(t, &key)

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
	} {
		if r.code != 429 {
			t.Errorf("%s: %d %s, want 429", name, r.code, r.body)
			continue
		}
		retryAfter(t, r)
	}
	mustDo(t, 200, "GET", b+"/api/v1/auth/me", "", bearerOf(key.Secret))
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
