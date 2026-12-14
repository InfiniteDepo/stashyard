// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// An expired exception warns and plans no change, rather than failing every plan of the workspace; a future
// expires_at replaces it. A new exception with a past expires_at, and a change that cannot be planned as no change,
// are refused.
func TestExceptionExpiredPlansNoChange(t *testing.T) {
	p := newPlanner(t, "stashyard_vulnerability_exception")
	past := time.Now().Add(-time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	earlier := time.Now().Add(-48 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	future := time.Now().Add(24 * time.Hour).UTC().Truncate(time.Second).Format(time.RFC3339)
	config := map[string]tftypes.Value{"repository": p.str("r1"), "package": p.str("pkg:npm/lodash"),
		"advisories": p.strSet("CVE-2021-23337"), "reason": p.str("Not reachable."), "expires_at": p.str(past)}
	state := maps.Clone(config)
	maps.Copy(state, map[string]tftypes.Value{"id": p.str("7"), "ecosystem": p.str("npm"), "package_name": p.str("lodash"),
		"approver": p.str("admin"), "expired": p.boolean(true)})
	with := func(m map[string]tftypes.Value, kv ...any) map[string]tftypes.Value {
		out := maps.Clone(m)
		for i := 0; i < len(kv); i += 2 {
			out[kv[i].(string)] = kv[i+1].(tftypes.Value)
		}
		return out
	}
	severities := func(resp *tfprotov6.PlanResourceChangeResponse, s tfprotov6.DiagnosticSeverity) int {
		n := 0
		for _, d := range resp.Diagnostics {
			if d.Severity == s {
				n++
			}
		}
		return n
	}
	priorValue, err := tfprotov6.NewDynamicValue(p.typ, withNulls(p.typ, state))
	if err != nil {
		t.Fatal(err)
	}
	prior, err := priorValue.Unmarshal(p.typ)
	if err != nil {
		t.Fatal(err)
	}
	noChange := func(name string, resp *tfprotov6.PlanResourceChangeResponse) {
		t.Helper()
		if severities(resp, tfprotov6.DiagnosticSeverityError) > 0 || severities(resp, tfprotov6.DiagnosticSeverityWarning) != 1 {
			t.Errorf("%s: want one warning: %s", name, diagnostics(resp.Diagnostics))
		}
		planned, err := resp.PlannedState.Unmarshal(p.typ)
		if err != nil {
			t.Fatal(err)
		}
		if !planned.Equal(prior) {
			t.Errorf("%s: planned %v, want the state", name, planned)
		}
	}
	// Expired since it was created: the same configuration, every plan.
	noChange("expired", p.plan(state, config, nil))
	// Another past expires_at, and another reason: nothing is replaced with a past expires_at.
	noChange("past expires_at", p.plan(state, with(config, "expires_at", p.str(earlier), "reason", p.str("Other.")), nil))
	if resp := p.plan(state, with(config, "expires_at", p.str(earlier)), nil); !strings.Contains(diagnostics(resp.Diagnostics), "is in the past") {
		t.Errorf("another past expires_at: %s", diagnostics(resp.Diagnostics))
	}
	// A future expires_at replaces it.
	resp := p.plan(state, with(config, "expires_at", p.str(future)), nil)
	if len(resp.Diagnostics) > 0 || !slices.Contains(replaces(resp), "expires_at") {
		t.Errorf("future expires_at: replaced for %v; %s", replaces(resp), diagnostics(resp.Diagnostics))
	}
	// Setting an attribute the state does not have cannot keep the state's value: refused, with what to do.
	resp = p.plan(state, with(config, "versions", p.str("<4.17.21")), nil)
	if severities(resp, tfprotov6.DiagnosticSeverityError) != 1 || !strings.Contains(diagnostics(resp.Diagnostics), "future") {
		t.Errorf("new versions: %s", diagnostics(resp.Diagnostics))
	}
	// A new exception that has already expired.
	resp = p.plan(nil, config, nil)
	if severities(resp, tfprotov6.DiagnosticSeverityError) != 1 || !strings.Contains(diagnostics(resp.Diagnostics), "expires_at is in the past") {
		t.Errorf("create: %s", diagnostics(resp.Diagnostics))
	}
}
