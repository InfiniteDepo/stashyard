// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
)

// The schemas are valid (the framework checks them when Terraform asks for them) and name every resource and
// data source of the layout.
func TestSchemas(t *testing.T) {
	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	resp, err := srv.GetProviderSchema(context.Background(), &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	for _, d := range resp.Diagnostics {
		t.Errorf("%s: %s: %s", d.Severity, d.Summary, d.Detail)
	}
	var res, ds []string
	for k := range resp.ResourceSchemas {
		res = append(res, k)
	}
	for k := range resp.DataSourceSchemas {
		ds = append(ds, k)
	}
	wantRes := []string{"stashyard_api_token", "stashyard_ci_trust", "stashyard_group", "stashyard_permission",
		"stashyard_repository", "stashyard_service_account_token", "stashyard_setting", "stashyard_user",
		"stashyard_vulnerability_exception", "stashyard_webhook"}
	wantDS := []string{"stashyard_formats", "stashyard_group", "stashyard_groups", "stashyard_permission",
		"stashyard_repositories", "stashyard_repository", "stashyard_system_info", "stashyard_user", "stashyard_users"}
	if !sameElems(res, wantRes) || !sameElems(ds, wantDS) {
		t.Errorf("resources %v, data sources %v", res, ds)
	}
}

func sameElems(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	seen := map[string]int{}
	for _, x := range a {
		seen[x]++
	}
	for _, x := range b {
		if seen[x] == 0 {
			return false
		}
		seen[x]--
	}
	return true
}

func TestClientOptions(t *testing.T) {
	env := func(m map[string]string) func(string) string { return func(k string) string { return m[k] } }
	str := types.StringValue
	null := types.StringNull()
	base := providerModel{URL: null, Token: null, Username: null, Password: null, CACertFile: null, Timeout: null,
		InsecureSkipVerify: types.BoolNull(), MaxRetries: types.Int64Null()}

	// Everything from the environment.
	opts, diags := clientOptions(base, env(map[string]string{EnvURL: "https://registry.example.org", EnvToken: "sy_env"}), "1.0.0")
	if diags.HasError() || opts.URL != "https://registry.example.org" || opts.Token != "sy_env" || opts.MaxRetries != DefaultMaxRetries ||
		opts.UserAgent != "terraform-provider-stashyard/1.0.0" {
		t.Errorf("env: %+v %v", opts, diags)
	}

	// The block wins; a token in the block is not mixed with a username from the environment.
	m := base
	m.URL, m.Token, m.Timeout, m.MaxRetries = str("https://registry.example.org"), str("sy_block"), str("15s"), types.Int64Value(0)
	opts, diags = clientOptions(m, env(map[string]string{EnvUsername: "admin", EnvPassword: "pw"}), "dev")
	if diags.HasError() || opts.Token != "sy_block" || opts.Username != "" || opts.Timeout.String() != "15s" || opts.MaxRetries != 0 {
		t.Errorf("block token: %+v %v", opts, diags)
	}
	m = base
	m.URL, m.Username, m.Password = str("https://registry.example.org"), str("admin"), str("pw")
	opts, diags = clientOptions(m, env(map[string]string{EnvToken: "sy_env"}), "dev")
	if diags.HasError() || opts.Token != "" || opts.Username != "admin" {
		t.Errorf("block username: %+v %v", opts, diags)
	}

	for name, tc := range map[string]struct {
		m   providerModel
		env map[string]string
	}{
		"no url":        {base, map[string]string{EnvToken: "sy_x"}},
		"no credential": {base, map[string]string{EnvURL: "https://registry.example.org"}},
		"both":          {base, map[string]string{EnvURL: "https://registry.example.org", EnvToken: "sy_x", EnvUsername: "u", EnvPassword: "p"}},
		"no password":   {base, map[string]string{EnvURL: "https://registry.example.org", EnvUsername: "u"}},
		"bad timeout": {func() providerModel { x := base; x.Timeout = str("soon"); return x }(),
			map[string]string{EnvURL: "https://registry.example.org", EnvToken: "sy_x"}},
		"bad retries": {func() providerModel { x := base; x.MaxRetries = types.Int64Value(-1); return x }(),
			map[string]string{EnvURL: "https://registry.example.org", EnvToken: "sy_x"}},
	} {
		if _, diags := clientOptions(tc.m, env(tc.env), "dev"); !diags.HasError() {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestShortDuration(t *testing.T) {
	for in, want := range map[string]string{"1h0m0s": "1h", "30m0s": "30m", "1h30m0s": "1h30m", "12h0m5s": "12h0m5s",
		"45s": "45s", "0s": "0s", "": "", "30d": "30d"} {
		if got := shortDuration(in); got != want {
			t.Errorf("shortDuration(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestSemanticEquality(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		same bool
	}{{"10m", "10m0s", true}, {"30d", "720h0m0s", true}, {"1d", "24h", true}, {"1h", "30m", false}, {"x", "x0s", false}} {
		if got := sameDuration(tc.a, tc.b); got != tc.same {
			t.Errorf("sameDuration(%q, %q) = %t", tc.a, tc.b, got)
		}
	}
	for _, tc := range []struct {
		a, b string
		same bool
	}{{"10GiB", "10737418240", true}, {"1MB", "1000000", true}, {"1024", "1KiB", true}, {"1GB", "1GiB", false}} {
		if got := sameByteSize(tc.a, tc.b); got != tc.same {
			t.Errorf("sameByteSize(%q, %q) = %t", tc.a, tc.b, got)
		}
	}
	if !sameTime("2027-03-31T00:00:00Z", "2027-03-31T02:00:00+02:00") || sameTime("2027-03-31T00:00:00Z", "2027-03-31T00:00:01Z") {
		t.Error("sameTime")
	}

	// A prior value that means the same is kept; one that differs is not.
	if v := optString(types.StringValue("10m"), ptrTo("10m0s"), sameDuration); v.ValueString() != "10m" {
		t.Errorf("kept %v", v)
	}
	if v := optString(types.StringValue("10m"), ptrTo("1h0m0s"), sameDuration); v.ValueString() != "1h0m0s" {
		t.Errorf("drift %v", v)
	}
	// Zero values stay null unless configured.
	if v := optString(types.StringNull(), ptrTo(""), nil); !v.IsNull() {
		t.Errorf("empty string %v", v)
	}
	if v := optString(types.StringValue(""), nil, nil); v.IsNull() {
		t.Errorf("configured empty string %v", v)
	}
	if v := optBool(types.BoolNull(), ptrTo(false)); !v.IsNull() {
		t.Errorf("false %v", v)
	}
	if v := optBool(types.BoolValue(false), ptrTo(false)); v.IsNull() || v.ValueBool() {
		t.Errorf("configured false %v", v)
	}
	if v := optBool(types.BoolNull(), ptrTo(true)); !v.ValueBool() {
		t.Errorf("true %v", v)
	}
	if v := optInt64(types.Int64Null(), ptrTo(int64(0))); !v.IsNull() {
		t.Errorf("0 %v", v)
	}
	if v := optList(types.ListNull(types.StringType), &[]string{}); !v.IsNull() {
		t.Errorf("empty list %v", v)
	}
	if v := optList(listOf(nil), nil); v.IsNull() {
		t.Errorf("configured empty list %v", v)
	}
	if v := optSet(types.SetNull(types.StringType), &[]string{"a"}); len(v.Elements()) != 1 {
		t.Errorf("set %v", v)
	}
}

// fullRepository is a configuration with every block set.
func fullRepository() repositoryModel {
	return repositoryModel{
		ID: types.StringValue("r1"), Name: types.StringValue("r1"), Format: types.StringValue("generic"),
		Type: types.StringValue("local"), Description: types.StringValue("d"), AnonymousRead: types.BoolValue(true),
		Local: &localModel{
			AllowOverwrite: types.BoolValue(false),
			OverwriteRules: []overwriteRuleModel{{Pattern: types.StringValue("nightly/**"), Allow: types.BoolValue(true)}},
			MaxUploadSize:  types.Int64Value(1 << 20), VersionPolicy: types.StringNull(), Distribution: types.StringNull(),
			Quota: &quotaModel{SoftBytes: types.Int64Null(), HardBytes: types.Int64Value(1 << 30),
				SoftArtifacts: types.Int64Null(), HardArtifacts: types.Int64Value(100)},
			ExportTargets: []exportTargetModel{{
				Name: types.StringValue("backup"), Type: types.StringValue("s3"), Account: types.StringNull(),
				Container: types.StringNull(), Bucket: types.StringValue("b"), Region: types.StringValue("eu-west-1"),
				Prefix: types.StringValue("releases"), Endpoint: types.StringNull(), Deletes: types.BoolNull(),
				Credentials: &exportCredentialsModel{AccountKey: types.StringNull(), SASToken: types.StringNull(),
					AccessKeyID: types.StringValue("AKIDEXAMPLE"), SecretAccessKey: types.StringValue("s3cr3t"),
					RoleARN: types.StringNull(), ExternalID: types.StringNull()},
			}},
		},
		Vulnerabilities: &vulnPolicyModel{Mode: types.StringValue("block"), Severities: listOf([]string{"critical"}),
			FixedOnly: types.BoolValue(true), AllowLicenses: types.ListNull(types.StringType),
			DenyLicenses: listOf([]string{"AGPL-3.0-only"}), MinAge: types.StringValue("3d")},
		Cleanup: &cleanupPolicyModel{
			Enabled:  types.BoolValue(true),
			Schedule: &cleanupSchedule{At: types.StringValue("02:00"), Every: types.StringValue("1d")},
			Rules: []cleanupRuleModel{{Name: types.StringNull(), Paths: listOf([]string{"tmp/**"}), Action: types.StringValue("cleanup"),
				OlderThan: types.StringValue("30d"), NotDownloadedFor: types.StringNull(), KeepLatest: types.Int64Value(3),
				MaxSize: types.StringValue("10GiB"), PrereleaseOnly: types.BoolNull(), AllowDeleteLatest: types.BoolNull()}},
			Trash: &cleanupTrashConfig{Enabled: types.BoolValue(true), Retention: types.StringValue("14d")},
		},
	}
}

// serverRoundTrip sends m as the server receives it and answers the way the server writes values: durations as
// Go durations, sizes in bytes with a unit, defaults filled, write-only secrets dropped, a trailing slash on prefixes.
func serverRoundTrip(t *testing.T, in *apimodel.Repository) *apimodel.Repository {
	t.Helper()
	data, err := json.Marshal(in)
	if err != nil {
		t.Fatal(err)
	}
	var out apimodel.Repository
	if err := json.Unmarshal(data, &out); err != nil {
		t.Fatal(err)
	}
	norm := func(p *string) {
		if p != nil && *p != "" {
			d, err := parseDuration(*p)
			if err != nil {
				t.Fatal(err)
			}
			*p = d.String()
		}
	}
	if out.Vulnerabilities != nil {
		norm(out.Vulnerabilities.MinAge)
	}
	if c := out.Cleanup; c != nil {
		norm(c.Schedule.Every)
		norm(c.Trash.Retention)
		for i := range deref(c.Rules) {
			norm((*c.Rules)[i].OlderThan)
			if ms := (*c.Rules)[i].MaxSize; ms != nil {
				s, _ := ms.AsCleanupRuleMaxSize1()
				n, _ := parseByteSize(s)
				_ = ms.FromCleanupRuleMaxSize1(formatInt(n))
			}
		}
	}
	if l := out.Local; l != nil {
		for i := range deref(l.ExportTargets) {
			tg := &(*l.ExportTargets)[i]
			tg.Prefix = ptrTo(deref(tg.Prefix) + "/")
			if c := tg.Credentials; c != nil {
				set := func(s *string) *bool { return ptrTo(s != nil && *s != "") }
				c.SecretAccessKeySet, c.AccountKeySet, c.SasTokenSet = set(c.SecretAccessKey), set(c.AccountKey), set(c.SasToken)
				c.SecretAccessKey, c.AccountKey, c.SasToken = nil, nil, nil
			}
		}
	}
	if r := out.Remote; r != nil {
		r.PasswordSet = ptrTo(r.Password != nil && *r.Password != "")
		r.Password = nil
	}
	return &out
}

// A configuration read back from the server is the same configuration: the plan after an apply is empty.
func TestRepositoryRoundTrip(t *testing.T) {
	ctx := context.Background()
	for name, m := range map[string]repositoryModel{
		"full": fullRepository(),
		"minimal": {ID: types.StringValue("r1"), Name: types.StringValue("r1"), Format: types.StringValue("generic"),
			Type: types.StringValue("local"), Description: types.StringNull(), AnonymousRead: types.BoolNull()},
		"remote": {ID: types.StringValue("r2"), Name: types.StringValue("r2"), Format: types.StringValue("docker"),
			Type: types.StringValue("remote"), Description: types.StringNull(), AnonymousRead: types.BoolNull(),
			Remote: &remoteModel{URL: types.StringValue("https://registry.example.org"), Username: types.StringValue("u"),
				Password: types.StringValue("p"), Offline: types.BoolNull(), MetadataTTL: types.StringValue("10m"),
				Timeout: types.StringNull(), RateLimitWait: types.StringNull(), Include: types.ListNull(types.StringType),
				Exclude: listOf([]string{"**/*.sig"}), Distribution: types.StringNull(), FileHosts: types.ListNull(types.StringType),
				SumdbKeys: types.ListNull(types.StringType),
				CloudAuth: &cloudAuthModel{Type: types.StringValue("ecr"), Region: types.StringValue("eu-west-1"),
					RoleARN: types.StringNull(), ExternalID: types.StringNull(), TenantID: types.StringNull()}}},
		"virtual": {ID: types.StringValue("r3"), Name: types.StringValue("r3"), Format: types.StringValue("npm"),
			Type: types.StringValue("virtual"), Description: types.StringNull(), AnonymousRead: types.BoolNull(),
			Virtual: &virtualModel{Members: listOf([]string{"a", "b"}), DefaultDeploy: types.StringValue("a")}},
	} {
		var diags diag.Diagnostics
		in := m.toAPI(ctx, nil, &diags)
		if diags.HasError() {
			t.Fatalf("%s: %v", name, diags)
		}
		got := repositoryFromAPI(serverRoundTrip(t, in), &m)
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%s: read back\n%+v\nwant\n%+v", name, got, m)
		}
	}
}

// What the server fills in for a minimal local repository (local.allowOverwrite false, an empty description)
// stays out of the state; and on import (no prior state) zero values are null too.
func TestRepositoryDefaultsStayNull(t *testing.T) {
	api := &apimodel.Repository{Name: "r1", Format: "generic", Kind: "local", Description: ptrTo(""),
		AnonymousRead: ptrTo(false)}
	ensure(&api.Local).AllowOverwrite = ptrTo(false)
	for _, prior := range []*repositoryModel{nil, {Description: types.StringNull(), AnonymousRead: types.BoolNull()}} {
		got := repositoryFromAPI(api, prior)
		if got.Local != nil || !got.Description.IsNull() || !got.AnonymousRead.IsNull() {
			t.Errorf("prior %v: %+v", prior, got)
		}
	}
	// Imported with settings: they are all read.
	ensure(&api.Local).OverwriteRules = &[]apimodel.OverwriteRule{{Pattern: "**/latest", Allow: true}}
	got := repositoryFromAPI(api, nil)
	if got.Local == nil || len(got.Local.OverwriteRules) != 1 || !got.Local.AllowOverwrite.IsNull() {
		t.Errorf("import %+v", got.Local)
	}
}

// Write-only secrets: the configured value is sent; one removed from the configuration is cleared; one never
// managed here (an import) is left alone.
func TestWriteOnlySecrets(t *testing.T) {
	ctx := context.Background()
	var diags diag.Diagnostics
	prior := fullRepository()
	plan := fullRepository()
	plan.Local.ExportTargets[0].Credentials.SecretAccessKey = types.StringNull()
	in := plan.toAPI(ctx, &prior, &diags)
	if c := (*in.Local.ExportTargets)[0].Credentials; c.SecretAccessKey == nil || *c.SecretAccessKey != "" || c.AccountKey != nil {
		t.Errorf("removed secret: %+v", c)
	}
	imported := fullRepository()
	imported.Local.ExportTargets[0].Credentials.SecretAccessKey = types.StringNull()
	in = plan.toAPI(ctx, &imported, &diags)
	if c := (*in.Local.ExportTargets)[0].Credentials; c.SecretAccessKey != nil {
		t.Errorf("never-set secret sent: %v", *c.SecretAccessKey)
	}
	if v := writeOnly(types.StringValue("x"), false); v == nil || *v != "x" {
		t.Errorf("configured secret %v", v)
	}
	// A secret the server reports as no longer stored (cleared elsewhere) is null in the state, so it is planned again.
	got := repositoryFromAPI(serverRoundTrip(t, prior.toAPI(ctx, nil, &diags)), &prior)
	if got.Local.ExportTargets[0].Credentials.SecretAccessKey.ValueString() != "s3cr3t" {
		t.Errorf("stored secret lost: %+v", got.Local.ExportTargets[0].Credentials)
	}
	cleared := serverRoundTrip(t, prior.toAPI(ctx, nil, &diags))
	(*cleared.Local.ExportTargets)[0].Credentials.SecretAccessKeySet = ptrTo(false)
	got = repositoryFromAPI(cleared, &prior)
	if !got.Local.ExportTargets[0].Credentials.SecretAccessKey.IsNull() {
		t.Errorf("cleared secret kept: %v", got.Local.ExportTargets[0].Credentials.SecretAccessKey)
	}
	if storedSecret(types.StringValue("x"), ptrTo(false)) != types.StringNull() || storedSecret(types.StringValue("x"), ptrTo(true)) != types.StringValue("x") {
		t.Error("storedSecret")
	}
	if diags.HasError() {
		t.Fatal(diags)
	}
}

func TestPermissionMapping(t *testing.T) {
	ctx := context.Background()
	m := permissionModel{ID: types.StringValue("p"), Name: types.StringValue("p"), Repositories: setOf([]string{"npm-*"}),
		Paths: types.SetNull(types.StringType)}
	var diags diag.Diagnostics
	m.Grants, diags = types.SetValueFrom(ctx, types.ObjectType{AttrTypes: grantAttrTypes}, []grantModel{
		{User: types.StringNull(), Group: types.StringValue("dev"), Actions: setOf([]string{"read", "deploy"})},
		{User: types.StringValue("alice"), Group: types.StringNull(), Actions: setOf([]string{"manage"})},
	})
	in := m.toAPI(ctx, &diags)
	if diags.HasError() || len(*in.Grants) != 2 || in.Paths != nil {
		t.Fatalf("%+v %v", in, diags)
	}
	data, _ := json.Marshal(in)
	var back apimodel.PermissionTarget
	_ = json.Unmarshal(data, &back)
	got, d := permissionFromAPI(&back, &m)
	if d.HasError() || !got.Grants.Equal(m.Grants) || !got.Repositories.Equal(m.Repositories) || !got.Paths.IsNull() {
		t.Errorf("read back %+v %v", got, d)
	}
}

func TestSettingDecoding(t *testing.T) {
	s := &apimodel.Setting{Value: map[string]any{"maxLifetime": "4320h0m0s", "defaultLifetime": "720h0m0s", "allowNonExpiring": false}}
	prior := &settingModel{TokenPolicy: &tokenPolicyModel{MaxLifetime: types.StringValue("180d"),
		DefaultLifetime: types.StringValue("30d"), AllowNonExpiring: types.BoolNull()}}
	got, err := settingFromAPI(settingTokenPolicy, s, prior)
	if err != nil || got.TokenPolicy.MaxLifetime.ValueString() != "180d" || !got.TokenPolicy.AllowNonExpiring.IsNull() {
		t.Errorf("%+v %v", got.TokenPolicy, err)
	}
	s = &apimodel.Setting{Value: map[string]any{"mode": "block", "severities": []any{"critical", "high"}}}
	got, err = settingFromAPI(settingVulnPolicy, s, nil)
	if err != nil || got.VulnerabilityPolicy.Mode.ValueString() != "block" || len(got.VulnerabilityPolicy.Severities.Elements()) != 2 {
		t.Errorf("%+v %v", got.VulnerabilityPolicy, err)
	}
}

func TestTokenAndWebhookMapping(t *testing.T) {
	tk := tokenFromAPI(&apimodel.Token{Id: ptrTo(7), Name: ptrTo("ci"), Owner: ptrTo("svc"), Hint: ptrTo("sy_ab"),
		ReadOnly: ptrTo(false), Repositories: &[]string{}}, "sy_secret", nil)
	// What the server has, as it is: an unrestricted key that never expires (also after an import, with no prior).
	if tk.ID.ValueString() != "7" || tk.Secret.ValueString() != "sy_secret" || tk.ReadOnly.IsNull() || tk.ReadOnly.ValueBool() ||
		tk.Repositories.IsNull() || len(tk.Repositories.Elements()) != 0 || tk.ExpiresAt.ValueString() != "" ||
		!tk.NeverExpires.ValueBool() || !tk.ExpiresIn.IsNull() {
		t.Errorf("token %+v", tk)
	}
	// A key limited by the provider's own key, and an expiry.
	exp := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	scoped := tokenFromAPI(&apimodel.Token{Id: ptrTo(8), ReadOnly: ptrTo(true), Repositories: &[]string{"b", "a"}, ExpiresAt: &exp}, "", nil)
	if !scoped.ReadOnly.ValueBool() || !sameStrings(scoped.Repositories, setOf([]string{"a", "b"})) || scoped.NeverExpires.ValueBool() ||
		scoped.ExpiresAt.ValueString() != "2027-01-02T03:04:05Z" {
		t.Errorf("token %+v", scoped)
	}
	// Reads keep the secret from the state.
	again := tokenFromAPI(&apimodel.Token{Id: ptrTo(7)}, "", &tk)
	if again.Secret.ValueString() != "sy_secret" {
		t.Errorf("secret lost: %v", again.Secret)
	}
	wh := webhookFromAPI(&apimodel.Webhook{Id: ptrTo(int64(3)), Url: ptrTo("https://registry.example.org/h"),
		Events: &[]apimodel.WebhookEvents{"artifact.deleted", "*"}, Enabled: ptrTo(true), Description: ptrTo("")},
		&webhookModel{Secret: types.StringValue("0123456789abcdef"), Description: types.StringNull(), Repository: types.StringNull()})
	if wh.ID.ValueString() != "3" || len(wh.Events.Elements()) != 2 || !wh.Description.IsNull() || !wh.Repository.IsNull() ||
		wh.Secret.ValueString() != "0123456789abcdef" {
		t.Errorf("webhook %+v", wh)
	}
}
