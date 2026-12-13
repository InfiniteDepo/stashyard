// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"slices"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

// TestKeyUsePatternAudit: a key used from a new network, or again after a long idle period, gets one
// token.use-pattern entry in the audit log, whichever of two nodes serves the use; ordinary use gets none.
func TestKeyUsePatternAudit(t *testing.T) {
	nodes := clusterWith(t, 2, func(c *config.Config) {
		c.Server.TrustProxyHeaders = true
		c.Auth.KeyUse.WriteInterval = time.Second
	})
	a, b := nodes[0].url, nodes[1].url
	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"ivy","password":"`+userPW+`"}`, admin)
	var key struct {
		ID     int64
		Secret string
	}
	mustDo(t, 201, "POST", a+"/api/v1/tokens", `{"name":"laptop"}`, map[string]string{"Authorization": "Basic " + basic("ivy", userPW),
		"Content-Type": "application/json"}).json(t, &key)
	from := func(base, ip string) {
		t.Helper()
		mustDo(t, 200, "GET", base+"/api/v1/auth/me", "", map[string]string{"Authorization": "Bearer " + key.Secret,
			"X-Forwarded-For": ip})
	}
	type entry struct {
		Actor, Action, Target, IP string
		Details                   map[string]any
	}
	audited := func() []entry {
		var out struct{ Entries []entry }
		mustDo(t, 200, "GET", a+"/api/v1/audit?action=token.use-pattern", "", admin).json(t, &out)
		return out.Entries
	}
	knownNetworks := func() []string {
		var out struct {
			Tokens []struct {
				ID            int64
				KnownNetworks []string
			}
		}
		mustDo(t, 200, "GET", a+"/api/v1/tokens", "", map[string]string{"Authorization": "Bearer " + key.Secret,
			"X-Forwarded-For": "192.0.2.10"}).json(t, &out)
		for _, tk := range out.Tokens {
			if tk.ID == key.ID {
				return tk.KnownNetworks
			}
		}
		return nil
	}
	waitFor := func(what string, ok func() bool) {
		t.Helper()
		for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(50 * time.Millisecond) {
			if ok() {
				return
			}
		}
		t.Fatalf("timed out waiting for %s", what)
	}

	// The first use seeds the key's networks without an entry; more use from the same /24 adds nothing.
	from(a, "192.0.2.10")
	waitFor("the first use to be recorded", func() bool { return slices.Equal(knownNetworks(), []string{"192.0.2.0/24"}) })
	from(b, "192.0.2.99")
	from(a, "192.0.2.10")
	// Both nodes see the key used from a new network at once: one entry.
	from(a, "198.51.100.7")
	from(b, "198.51.100.8")
	waitFor("the new network to be recorded", func() bool { return len(knownNetworks()) == 2 })
	time.Sleep(200 * time.Millisecond) // let any second write land
	got := audited()
	if len(got) != 1 {
		t.Fatalf("entries = %+v", got)
	}
	e := got[0]
	if e.Actor != "ivy" || e.Target != "ivy" || e.IP != "198.51.100.7" && e.IP != "198.51.100.8" ||
		e.Details["network"] != "198.51.100.0/24" || e.Details["name"] != "laptop" {
		t.Errorf("entry = %+v", e)
	}
	if r, _ := e.Details["reasons"].([]any); len(r) != 1 || r[0] != "new-network" {
		t.Errorf("reasons = %v", e.Details["reasons"])
	}

	// Idle for longer than auth.keyUse.idleAfter (30 days by default): the next use is an entry.
	if _, err := nodes[0].app.Pool.Exec(context.Background(),
		"UPDATE tokens SET last_used_at = now() - interval '40 days' WHERE id = $1", key.ID); err != nil {
		t.Fatal(err)
	}
	time.Sleep(1100 * time.Millisecond) // past the write interval of the nodes' memory
	from(b, "192.0.2.10")
	waitFor("the idle use to be audited", func() bool { return len(audited()) == 2 })
	e = audited()[0]
	if r, _ := e.Details["reasons"].([]any); len(r) != 1 || r[0] != "idle" || e.Details["idleFor"] == nil {
		t.Errorf("idle entry = %+v", e)
	}
}
