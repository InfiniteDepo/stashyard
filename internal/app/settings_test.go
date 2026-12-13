// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/config"
)

type settingValue struct {
	Value     map[string]any
	Source    string
	Config    map[string]any
	UpdatedBy string
}

// TestEditableSettings: an admin changes the API key policy and the global vulnerability policy at run time. The
// saved value overrides the configuration on every node, is audited, and a reset returns to the configuration.
func TestEditableSettings(t *testing.T) {
	nodes := clusterWith(t, 2, func(c *config.Config) { c.Vulnerabilities.Policy.Mode = "report-only" })
	a, b := nodes[0].url, nodes[1].url
	get := func(base string) map[string]settingValue {
		var out map[string]settingValue
		mustDo(t, 200, "GET", base+"/api/v1/system/settings", "", admin).json(t, &out)
		return out
	}
	s := get(b)
	if v := s["tokenPolicy"]; v.Source != "config" || v.Value["maxLifetime"] != "8760h0m0s" {
		t.Fatalf("tokenPolicy = %+v", v)
	}
	if v := s["vulnerabilityPolicy"]; v.Source != "config" || v.Value["mode"] != "report-only" {
		t.Fatalf("vulnerabilityPolicy = %+v", v)
	}

	mustDo(t, 201, "POST", a+"/api/v1/users", `{"username":"kim","password":"`+userPW+`"}`, admin)
	kim := cookieHdr(login(t, b, "kim", userPW), true)
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"long","expiresIn":"60d"}`, kim)

	// Invalid values and unknown settings are refused, and change nothing.
	mustDo(t, 400, "PUT", a+"/api/v1/system/settings/tokenPolicy", `{"maxLifetime":"30d","defaultLifetime":"0s"}`, admin)
	mustDo(t, 400, "PUT", a+"/api/v1/system/settings/tokenPolicy", `{"maxLifetime":"30d","defaultLifetime":"7d","colour":1}`, admin)
	mustDo(t, 400, "PUT", a+"/api/v1/system/settings/vulnerabilityPolicy", `{"mode":"sometimes"}`, admin)
	mustDo(t, 404, "PUT", a+"/api/v1/system/settings/storage", `{}`, admin)
	mustDo(t, 404, "DELETE", a+"/api/v1/system/settings/storage", "", admin)

	var put settingValue
	mustDo(t, 200, "PUT", a+"/api/v1/system/settings/tokenPolicy",
		`{"maxLifetime":"30d","defaultLifetime":"7d","allowNonExpiring":false}`, admin).json(t, &put)
	if put.Source != "database" || put.Value["maxLifetime"] != "720h0m0s" || put.Config["maxLifetime"] != "8760h0m0s" {
		t.Errorf("after PUT = %+v", put)
	}
	mustDo(t, 200, "PUT", a+"/api/v1/system/settings/vulnerabilityPolicy", `{"mode":"block","severities":["critical"]}`, admin)

	// The other node applies the new policy once it hears of the change.
	waitFor(t, func() bool { return get(b)["tokenPolicy"].Source == "database" })
	if v := get(b)["vulnerabilityPolicy"]; v.Source != "database" || v.Value["mode"] != "block" {
		t.Errorf("vulnerabilityPolicy on node b = %+v", v)
	}
	mustDo(t, 400, "POST", b+"/api/v1/tokens", `{"name":"long2","expiresIn":"60d"}`, kim)
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"short","expiresIn":"20d"}`, kim)

	var audit struct {
		Entries []struct {
			Action, Target string
			Details        map[string]map[string]any
		}
	}
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=settings.update", "", admin).json(t, &audit)
	if len(audit.Entries) != 2 || !slices.ContainsFunc(audit.Entries, func(e struct {
		Action, Target string
		Details        map[string]map[string]any
	}) bool {
		return e.Target == "tokenPolicy" && e.Details["before"]["maxLifetime"] == "8760h0m0s" && e.Details["after"]["maxLifetime"] == "720h0m0s"
	}) {
		t.Errorf("audit = %+v", audit.Entries)
	}

	// Reset returns to the configuration on both nodes.
	var reset settingValue
	mustDo(t, 200, "DELETE", a+"/api/v1/system/settings/tokenPolicy", "", admin).json(t, &reset)
	if reset.Source != "config" || reset.Value["maxLifetime"] != "8760h0m0s" {
		t.Errorf("after reset = %+v", reset)
	}
	waitFor(t, func() bool { return get(b)["tokenPolicy"].Source == "config" })
	mustDo(t, 201, "POST", b+"/api/v1/tokens", `{"name":"long3","expiresIn":"60d"}`, kim)
	mustDo(t, 200, "GET", a+"/api/v1/audit?action=settings.reset", "", admin).json(t, &audit)
	if len(audit.Entries) != 1 || audit.Entries[0].Target != "tokenPolicy" {
		t.Errorf("reset audit = %+v", audit.Entries)
	}

	// Config as code sets settings too; a document without them leaves them alone.
	var res struct{ Created, Updated []string }
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", `
settings:
  tokenPolicy: {maxLifetime: 90d, defaultLifetime: 30d, allowNonExpiring: true}
`, admin).json(t, &res)
	if !slices.Contains(res.Created, "setting/tokenPolicy") {
		t.Errorf("apply = %+v", res)
	}
	waitFor(t, func() bool { return get(b)["tokenPolicy"].Value["maxLifetime"] == "2160h0m0s" })
	if v := get(b)["tokenPolicy"]; v.Value["allowNonExpiring"] != true || v.UpdatedBy != "config as code" {
		t.Errorf("applied tokenPolicy = %+v", v)
	}
	mustDo(t, 200, "POST", a+"/api/v1/system/apply", "groups: []\n", admin)
	if v := get(a)["tokenPolicy"]; v.Source != "database" {
		t.Errorf("tokenPolicy after an unrelated apply = %+v", v)
	}
	mustDo(t, 400, "POST", a+"/api/v1/system/apply", "settings:\n  tokenPolicy: {maxLifetime: 0s, defaultLifetime: 1d}\n", admin)
	mustDo(t, 400, "POST", a+"/api/v1/system/apply", "settings:\n  storage: {}\n", admin)

	mustDo(t, 401, "GET", a+"/api/v1/system/settings", "", nil)
}
