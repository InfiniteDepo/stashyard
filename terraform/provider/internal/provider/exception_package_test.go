// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/resource/schema/planmodifier"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// The server writes a package back as the package URL of its normalised name (internal/vuln packageRef).
func TestSamePackage(t *testing.T) {
	for _, tc := range []struct {
		config, server string
		same           bool
	}{
		{"pkg:npm/lodash", "pkg:npm/lodash", true},
		{"pkg:npm/@angular/core", "pkg:npm/%40angular/core", true},
		{"pkg:npm/%40angular/core", "pkg:npm/%40angular/core", true},
		{"pkg:npm/@angular/core", "pkg:npm/%40angular/common", false},
		{"pkg:pypi/Django", "pkg:pypi/django", true},
		{"pkg:pypi/foo_bar", "pkg:pypi/foo-bar", true},
		{"pkg:pypi/Foo.Bar__Baz", "pkg:pypi/foo-bar-baz", true},
		{"pkg:pypi/foo_bar", "pkg:pypi/foo-baz", false},
		{"pkg:golang/GitHub.com/Example-Org/Example-Repo", "pkg:golang/github.com/example-org/example-repo", true},
		{"pkg:maven/org.example/lib", "pkg:maven/org.example/lib", true},
		{"pkg:maven/org.example/Lib", "pkg:maven/org.example/lib", false}, // Maven names are case-sensitive
		{"pkg:nuget/Newtonsoft.Json", "pkg:nuget/newtonsoft.json", true},
		{"pkg:npm/lodash", "pkg:pypi/lodash", false},
		{"pkg:deb/debian/curl?distro=debian-12", "Debian:12/curl", true},
		{"pkg:deb/debian/curl?distro=debian-12", "Debian:12/wget", false},
		{"not a purl", "not a purl", false},
	} {
		if got := samePackage(tc.config, tc.server); got != tc.same {
			t.Errorf("samePackage(%q, %q) = %v, want %v", tc.config, tc.server, got, tc.same)
		}
	}
}

// After an apply the state keeps the configured spelling, so the plan is empty and there is no inconsistent result.
func TestExceptionKeepsTheConfiguredSpelling(t *testing.T) {
	ctx := context.Background()
	plan := exceptionModel{
		Package: types.StringValue("pkg:npm/@angular/core"), Reason: types.StringValue("Not reachable.\n"),
		ExpiresAt: types.StringValue("2027-03-31T00:00:00Z"), Advisories: types.SetNull(types.StringType),
		Rules: types.SetNull(types.StringType),
	}
	id := int64(7)
	pkg := "pkg:npm/%40angular/core"
	out := &apimodel.VulnException{Id: &id, Repository: "r1", Package: &pkg, Reason: "Not reachable.",
		ExpiresAt: time.Date(2027, 3, 31, 0, 0, 0, 0, time.UTC)}
	got := exceptionFromAPI(out, &plan)
	if got.Package != plan.Package || got.Reason != plan.Reason {
		t.Errorf("package %v, reason %v: want the configured values", got.Package, got.Reason)
	}
	// After an import, the state has the server's spelling and the configuration means the same: no change.
	for _, tc := range []struct {
		m             keepEquivalent
		config, state string
		keep          bool
	}{
		{keepEquivalent{eq: samePackage}, "pkg:pypi/Django", "pkg:pypi/django", true},
		{keepEquivalent{eq: samePackage}, "pkg:pypi/flask", "pkg:pypi/django", false},
		{keepEquivalent{eq: sameReason}, "Not reachable.\n", "Not reachable.", true},
		{keepEquivalent{eq: sameReason}, "Reachable.", "Not reachable.", false},
	} {
		req := planmodifier.StringRequest{ConfigValue: types.StringValue(tc.config), StateValue: types.StringValue(tc.state),
			PlanValue: types.StringValue(tc.config)}
		resp := &planmodifier.StringResponse{PlanValue: req.PlanValue}
		tc.m.PlanModifyString(ctx, req, resp)
		if kept := resp.PlanValue.ValueString() == tc.state; kept != tc.keep {
			t.Errorf("%q over %q: planned %v", tc.config, tc.state, resp.PlanValue)
		}
	}
}
