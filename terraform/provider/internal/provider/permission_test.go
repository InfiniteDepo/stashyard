// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/attr"
	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

func grants(t *testing.T, gs ...grantModel) types.Set {
	t.Helper()
	s, d := types.SetValueFrom(context.Background(), types.ObjectType{AttrTypes: grantAttrTypes}, gs)
	if d.HasError() {
		t.Fatal(d)
	}
	return s
}

func grant(user, group string, everyone types.Bool, actions ...string) grantModel {
	g := grantModel{User: types.StringNull(), Group: types.StringNull(), Everyone: everyone, Actions: setOf(actions)}
	if user != "" {
		g.User = types.StringValue(user)
	}
	if group != "" {
		g.Group = types.StringValue(group)
	}
	return g
}

// roundTrip sends m as the server would get it, and maps what the server would answer back with m as the prior
// state (the server writes the same fields it reads).
func roundTrip(t *testing.T, m *permissionModel) (*apimodel.PermissionTarget, permissionModel) {
	t.Helper()
	var diags diag.Diagnostics
	in := m.toAPI(context.Background(), &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	data, _ := json.Marshal(in)
	var back apimodel.PermissionTarget
	if err := json.Unmarshal(data, &back); err != nil {
		t.Fatal(err)
	}
	got, d := permissionFromAPI(&back, m)
	if d.HasError() {
		t.Fatal(d)
	}
	return in, got
}

// Build patterns and everyone grants are sent, and read back as configured, so the plan after an apply is empty.
func TestPermissionBuildsRoundTrip(t *testing.T) {
	m := permissionModel{ID: types.StringValue("app-builds"), Name: types.StringValue("app-builds"),
		Repositories: types.SetNull(types.StringType), Paths: types.SetNull(types.StringType),
		Builds: setOf([]string{"app-*", "team-a-*"}),
		Grants: grants(t,
			grant("ci-publisher", "", types.BoolNull(), "deploy", "annotate"),
			grant("", "developers", types.BoolValue(false), "read"),
			grant("", "", types.BoolValue(true), "read"),
		)}
	in, got := roundTrip(t, &m)
	if in.Repositories != nil || !reflect.DeepEqual(deref(in.Builds), []string{"app-*", "team-a-*"}) &&
		!reflect.DeepEqual(deref(in.Builds), []string{"team-a-*", "app-*"}) {
		t.Errorf("sent %+v", in)
	}
	everyone := 0
	for _, g := range deref(in.Grants) {
		if deref(g.Everyone) {
			everyone++
			if g.User != nil || g.Group != nil {
				t.Errorf("everyone grant names a subject: %+v", g)
			}
		}
	}
	if everyone != 1 {
		t.Errorf("sent %d everyone grants", everyone)
	}
	if !got.Builds.Equal(m.Builds) || !got.Repositories.IsNull() || !got.Grants.Equal(m.Grants) {
		t.Errorf("read back %+v, want %+v", got, m)
	}
}

// An import (no prior state) of a target such as default-builds holds its build patterns and everyone grant, and
// leaves the attributes the server does not set null: an import followed by a plan of the same configuration is
// empty.
func TestPermissionImportedBuildsTarget(t *testing.T) {
	var p apimodel.PermissionTarget
	if err := json.Unmarshal([]byte(`{"name": "default-builds", "repositories": [], "paths": [], "builds": ["**"],
		"grants": [{"everyone": true, "actions": ["read", "deploy", "annotate", "delete"]}]}`), &p); err != nil {
		t.Fatal(err)
	}
	got, d := permissionFromAPI(&p, nil)
	if d.HasError() {
		t.Fatal(d)
	}
	want := grants(t, grant("", "", types.BoolValue(true), "read", "deploy", "annotate", "delete"))
	if !got.Builds.Equal(setOf([]string{"**"})) || !got.Repositories.IsNull() || !got.Paths.IsNull() || !got.Grants.Equal(want) {
		t.Errorf("imported %+v", got)
	}
}

// A target without builds reads back with builds null, as the provider's first version wrote its state, so an
// upgrade plans no change.
func TestPermissionWithoutBuildsUnchanged(t *testing.T) {
	m := permissionModel{ID: types.StringValue("p"), Name: types.StringValue("p"), Repositories: setOf([]string{"npm-*"}),
		Paths: types.SetNull(types.StringType), Builds: types.SetNull(types.StringType),
		Grants: grants(t, grant("alice", "", types.BoolNull(), "manage"))}
	in, got := roundTrip(t, &m)
	if in.Builds != nil {
		t.Errorf("sent builds %v", *in.Builds)
	}
	if !got.Builds.IsNull() || !got.Grants.Equal(m.Grants) {
		t.Errorf("read back %+v", got)
	}
}

func TestPermissionValidate(t *testing.T) {
	ctx := context.Background()
	none, unknown := types.SetNull(types.StringType), types.SetUnknown(types.StringType)
	repos, builds := setOf([]string{"npm-*"}), setOf([]string{"app-*"})
	for _, tc := range []struct {
		name                string
		repositories, paths types.Set
		builds              types.Set
		grants              []grantModel
		wantErr             string
	}{
		{name: "repositories", repositories: repos, paths: none, builds: none},
		{name: "builds", repositories: none, paths: none, builds: builds},
		{name: "both", repositories: repos, paths: setOf([]string{"a/**"}), builds: builds},
		{name: "unknown", repositories: unknown, paths: setOf([]string{"a/**"}), builds: none},
		{name: "nothing", repositories: none, paths: none, builds: setOf(nil), wantErr: "Nothing to grant on"},
		{name: "paths without repositories", repositories: none, paths: setOf([]string{"a/**"}), builds: builds,
			wantErr: "Paths without repositories"},
		{name: "everyone", repositories: none, paths: none, builds: builds,
			grants: []grantModel{grant("", "", types.BoolValue(true), "read")}},
		{name: "user and everyone", repositories: none, paths: none, builds: builds,
			grants: []grantModel{grant("alice", "", types.BoolValue(true), "read")}, wantErr: "Grant subject"},
		{name: "no subject", repositories: repos, paths: none, builds: none,
			grants: []grantModel{grant("", "", types.BoolValue(false), "read")}, wantErr: "Grant subject"},
		{name: "subject unknown", repositories: repos, paths: none, builds: none,
			grants: []grantModel{{User: types.StringUnknown(), Group: types.StringNull(), Everyone: types.BoolNull(),
				Actions: setOf([]string{"read"})}}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := permissionModel{Name: types.StringValue("p"), Repositories: tc.repositories, Paths: tc.paths,
				Builds: tc.builds, Grants: types.SetNull(types.ObjectType{AttrTypes: grantAttrTypes})}
			if tc.grants != nil {
				m.Grants = grants(t, tc.grants...)
			}
			diags := m.validate(ctx)
			var got string
			for _, d := range diags.Errors() {
				got += d.Summary() + "; "
			}
			if (tc.wantErr == "") != (got == "") || !strings.Contains(got, tc.wantErr) {
				t.Errorf("errors %q, want %q", got, tc.wantErr)
			}
		})
	}
}

// An update keeps the fields of the server's target that the provider does not manage, and sends the managed ones
// as configured: removing builds from the configuration clears them.
func TestPermissionUpdateKeepsUnmanaged(t *testing.T) {
	cur := map[string]any{"name": "p", "repositories": []any{"npm-*"}, "builds": []any{"app-*"}, "futureField": "keep",
		"grants": []any{map[string]any{"everyone": true, "actions": []any{"read"}}}}
	m := permissionModel{Name: types.StringValue("p"), Repositories: setOf([]string{"npm-*"}),
		Paths: types.SetNull(types.StringType), Builds: types.SetNull(types.StringType),
		Grants: grants(t, grant("alice", "", types.BoolNull(), "read"))}
	var diags diag.Diagnostics
	body, err := preserveFields(m.toAPI(context.Background(), &diags), cur, managedPermissionFields)
	if err != nil || diags.HasError() {
		t.Fatal(err, diags)
	}
	if body["futureField"] != "keep" || body["builds"] != nil {
		t.Errorf("sent %v", body)
	}
	gs := body["grants"].([]any)
	if len(gs) != 1 || gs[0].(map[string]any)["user"] != "alice" || gs[0].(map[string]any)["everyone"] != nil {
		t.Errorf("grants %v", gs)
	}
}

func TestManagedPermissionFieldsExist(t *testing.T) {
	checkManagedFields(t, reflect.TypeFor[apimodel.PermissionTarget](), managedPermissionFields)
	// Every field of the model is managed: a new one in api/openapi.yaml needs a decision here.
	typ := reflect.TypeFor[apimodel.PermissionTarget]()
	for i := range typ.NumField() {
		if n := strings.Split(typ.Field(i).Tag.Get("json"), ",")[0]; !hasKey(managedPermissionFields, n) {
			t.Errorf("%s is not managed", n)
		}
	}
}

// The build retention setting is sent as configured and read back with the configured spelling of equal values;
// an import holds what the server wrote.
func TestBuildRetentionRoundTrip(t *testing.T) {
	ctx := context.Background()
	props, _ := types.MapValueFrom(ctx, types.StringType, map[string]string{"retain": "true"})
	b := &buildRetentionModel{
		Schedule: &cleanupSchedule{At: types.StringValue("03:00"), Every: types.StringValue("24h")},
		Rules: []buildRetentionRuleModel{
			{Name: types.StringNull(), Builds: listOf([]string{"release-*"}), Action: types.StringValue("keep"),
				OlderThan: types.StringNull(), KeepLatest: types.Int64Null(), DeleteArtifacts: types.BoolNull()},
			{Name: types.StringValue("nightlies"), Builds: listOf([]string{"nightly-*", "app-*"}), Action: types.StringNull(),
				OlderThan: types.StringValue("30d"), KeepLatest: types.Int64Value(10), DeleteArtifacts: types.BoolValue(false),
				Exclude: &buildRetentionExcludeModel{PromotionStatus: listOf([]string{"released"}), Properties: props,
					Open: types.BoolValue(false)}},
		},
	}
	var diags diag.Diagnostics
	in := b.toAPI(ctx, &diags)
	if diags.HasError() {
		t.Fatal(diags)
	}
	data, _ := json.Marshal(in)
	for _, want := range []string{`"action":"keep"`, `"olderThan":"30d"`, `"keepLatest":10`, `"open":false`,
		`"properties":{"retain":"true"}`, `"at":"03:00"`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("sent %s, want %s in it", data, want)
		}
	}
	// As the server writes it: periods in its own spelling.
	server := strings.ReplaceAll(string(data), `"every":"24h"`, `"every":"1d"`)
	s := &apimodel.Setting{}
	if err := json.Unmarshal([]byte(`{"value":`+server+`}`), s); err != nil {
		t.Fatal(err)
	}
	got, err := settingFromAPI(settingBuildRetention, s, &settingModel{BuildRetention: b})
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(got.BuildRetention, b) {
		t.Errorf("read back %+v, want %+v", got.BuildRetention, b)
	}
	imported, err := settingFromAPI(settingBuildRetention, s, nil)
	if err != nil {
		t.Fatal(err)
	}
	r := imported.BuildRetention.Rules
	if len(r) != 2 || r[1].Exclude == nil || !r[1].Exclude.Open.Equal(types.BoolValue(false)) ||
		imported.BuildRetention.Schedule.Every.ValueString() != "1d" || !r[0].Action.Equal(types.StringValue("keep")) ||
		r[0].Exclude != nil {
		t.Errorf("imported %+v", imported.BuildRetention)
	}
}

func TestSettingBlockPerKey(t *testing.T) {
	m := settingModel{Key: types.StringValue(settingBuildRetention), BuildRetention: &buildRetentionModel{}}
	for k, set := range m.blocks() {
		if set != (k == settingBuildRetention) {
			t.Errorf("%s: %v", k, set)
		}
	}
	for _, k := range []string{settingVulnPolicy, settingTokenPolicy, settingBuildRetention} {
		if settingBlocks[k] == "" {
			t.Errorf("no block for %s", k)
		}
	}
}

func hasKey(m fieldTree, k string) bool {
	_, ok := m[k]
	return ok
}

// Values known only at apply (from another resource) never fail the plan: unknown paths or repositories, and an
// unknown grant or set of grants.
func TestPermissionValidateUnknown(t *testing.T) {
	ctx := context.Background()
	objType := types.ObjectType{AttrTypes: grantAttrTypes}
	known := grants(t, grant("alice", "", types.BoolNull(), "read"))
	withUnknown := types.SetValueMust(objType, append(known.Elements(), types.ObjectUnknown(grantAttrTypes)))
	for _, tc := range []struct {
		name                      string
		repositories, paths, bset types.Set
		grants                    types.Set
	}{
		{name: "paths unknown, builds only", repositories: types.SetNull(types.StringType),
			paths: types.SetUnknown(types.StringType), bset: setOf([]string{"app-*"}), grants: known},
		{name: "repositories unknown", repositories: types.SetUnknown(types.StringType),
			paths: setOf([]string{"a/**"}), bset: types.SetNull(types.StringType), grants: known},
		{name: "grants unknown", repositories: setOf([]string{"npm-*"}), paths: types.SetNull(types.StringType),
			bset: types.SetNull(types.StringType), grants: types.SetUnknown(objType)},
		{name: "one grant unknown", repositories: setOf([]string{"npm-*"}), paths: types.SetNull(types.StringType),
			bset: types.SetNull(types.StringType), grants: withUnknown},
	} {
		t.Run(tc.name, func(t *testing.T) {
			m := permissionModel{Name: types.StringValue("p"), Repositories: tc.repositories, Paths: tc.paths,
				Builds: tc.bset, Grants: tc.grants}
			if d := m.validate(ctx); d.HasError() || d.WarningsCount() > 0 {
				t.Errorf("%v", d)
			}
		})
	}
	// A known invalid grant next to an unknown one is still refused.
	bad := types.SetValueMust(objType, []attr.Value{types.ObjectUnknown(grantAttrTypes),
		grants(t, grant("alice", "", types.BoolValue(true), "read")).Elements()[0]})
	m := permissionModel{Name: types.StringValue("p"), Repositories: setOf([]string{"npm-*"}),
		Paths: types.SetNull(types.StringType), Builds: types.SetNull(types.StringType), Grants: bad}
	if d := m.validate(ctx); !d.HasError() {
		t.Error("user and everyone in one grant accepted")
	}
}

// A grant to everyone that may change or remove content plans with a warning, not an error; read alone, or the
// same actions to a group, plans without one.
func TestPermissionBroadEveryoneWarns(t *testing.T) {
	ctx := context.Background()
	for _, tc := range []struct {
		grant grantModel
		want  string
	}{
		{grant("", "", types.BoolValue(true), "read"), ""},
		{grant("", "", types.BoolValue(true), "read", "annotate"), ""},
		{grant("", "", types.BoolValue(true), "read", "deploy"), "deploy"},
		{grant("", "", types.BoolValue(true), "manage"), "manage"},
		{grant("", "", types.BoolValue(true), "delete", "deploy"), "delete, deploy"},
		{grant("", "devs", types.BoolNull(), "manage"), ""},
	} {
		m := permissionModel{Name: types.StringValue("p"), Repositories: types.SetNull(types.StringType),
			Paths: types.SetNull(types.StringType), Builds: setOf([]string{"**"}), Grants: grants(t, tc.grant)}
		d := m.validate(ctx)
		if d.HasError() {
			t.Fatalf("%v", d)
		}
		var got string
		for _, w := range d.Warnings() {
			got += w.Detail()
		}
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("actions %v: warning %q, want %q", tc.grant.Actions, got, tc.want)
		}
	}
}

func TestBuildRetentionValidate(t *testing.T) {
	rule := func(action string, olderThan string, keep types.Int64) buildRetentionRuleModel {
		r := buildRetentionRuleModel{Name: types.StringNull(), Builds: listOf([]string{"app-*"}), Action: types.StringNull(),
			OlderThan: types.StringNull(), KeepLatest: keep, DeleteArtifacts: types.BoolNull()}
		if action != "" {
			r.Action = types.StringValue(action)
		}
		if olderThan != "" {
			r.OlderThan = types.StringValue(olderThan)
		}
		return r
	}
	none := types.Int64Null()
	keepExclude := rule("keep", "", none)
	keepExclude.Exclude = &buildRetentionExcludeModel{PromotionStatus: types.ListNull(types.StringType),
		Properties: types.MapNull(types.StringType), Open: types.BoolValue(false)}
	keepDelete := rule("keep", "", none)
	keepDelete.DeleteArtifacts = types.BoolValue(true)
	olderUnknown := rule("", "", none)
	olderUnknown.OlderThan = types.StringUnknown()
	for _, tc := range []struct {
		name    string
		rule    buildRetentionRuleModel
		wantErr string
	}{
		{"keep", rule("keep", "", none), ""},
		{"delete by age", rule("delete", "30d", none), ""},
		{"default action by count", rule("", "", types.Int64Value(5)), ""},
		{"action unknown", func() buildRetentionRuleModel { r := rule("", "", none); r.Action = types.StringUnknown(); return r }(), ""},
		{"older_than unknown", olderUnknown, ""},
		{"keep_latest unknown", rule("", "", types.Int64Unknown()), ""},
		{"keep with older_than", rule("keep", "30d", none), "Keep rule with criteria"},
		{"keep with keep_latest", rule("keep", "", types.Int64Value(3)), "Keep rule with criteria"},
		{"keep with exclude", keepExclude, "Keep rule with criteria"},
		{"keep with delete_artifacts", keepDelete, "Keep rule with criteria"},
		{"delete without criteria", rule("delete", "", none), "Delete rule without criteria"},
		{"default without criteria", rule("", "", types.Int64Value(0)), "Delete rule without criteria"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := buildRetentionModel{Rules: []buildRetentionRuleModel{rule("keep", "", none), tc.rule}}
			d := b.validate()
			var got string
			for _, e := range d.Errors() {
				got += e.Summary()
			}
			if (tc.wantErr == "") != (got == "") || !strings.Contains(got, tc.wantErr) {
				t.Errorf("errors %q, want %q", got, tc.wantErr)
			}
		})
	}
}
