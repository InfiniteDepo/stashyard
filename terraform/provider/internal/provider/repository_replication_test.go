// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"maps"
	"os"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/diag"
	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"

	"github.com/infinitedepo/stashyard/terraform/provider/internal/apimodel"
	"github.com/infinitedepo/stashyard/terraform/provider/internal/client"
)

func localRepository(l *localModel) repositoryModel {
	return repositoryModel{ID: types.StringValue("r1"), Name: types.StringValue("r1"), Format: types.StringValue("generic"),
		Type: types.StringValue("local"), Description: types.StringNull(), AnonymousRead: types.BoolNull(), Local: l}
}

func emptyLocal() *localModel {
	return &localModel{AllowOverwrite: types.BoolNull(), MaxUploadSize: types.Int64Null(), VersionPolicy: types.StringNull(),
		Distribution: types.StringNull()}
}

// A home's replication and a replica's definition are sent and read back as configured: the plan after an apply is
// empty, and an update sends them, so it does not turn replication off or drop the replica.
func TestReplicationRoundTrip(t *testing.T) {
	ctx := context.Background()
	home := emptyLocal()
	home.Replication = &replicationModel{Enabled: types.BoolValue(true), Peers: setOf([]string{"dr-west", "dr-east"})}
	homeOff := emptyLocal()
	// The schema's defaults fill a configuration's replication = {}.
	homeOff.Replication = &replicationModel{Enabled: types.BoolValue(false), Peers: setOf(nil)}
	replica := emptyLocal()
	replica.Replica = &replicaModel{Peer: types.StringValue("hq"), Repository: types.StringValue("libs"),
		Include: listOf([]string{"releases/**"}), Exclude: listOf([]string{"**/*.tmp"})}
	replicaOwnName := emptyLocal()
	replicaOwnName.Replica = &replicaModel{Peer: types.StringValue("hq"), Repository: types.StringNull(),
		Include: types.ListNull(types.StringType), Exclude: types.ListNull(types.StringType)}
	for name, m := range map[string]repositoryModel{
		"home": localRepository(home), "home, off": localRepository(homeOff),
		"replica": localRepository(replica), "replica of the same name": localRepository(replicaOwnName),
	} {
		var diags diag.Diagnostics
		in := m.toAPI(ctx, nil, &diags)
		if diags.HasError() {
			t.Fatalf("%s: %v", name, diags)
		}
		// An update sends them too (the prior state is the same).
		if up := m.toAPI(ctx, &m, &diags); !reflect.DeepEqual(up.Local, in.Local) {
			t.Errorf("%s: update sends %+v, create %+v", name, up.Local, in.Local)
		}
		got := repositoryFromAPI(serverRoundTrip(t, in), &m)
		if !reflect.DeepEqual(got, m) {
			t.Errorf("%s: read back\n%+v\nwant\n%+v", name, got.Local, m.Local)
		}
		// Imported (no prior state): the same.
		if imported := repositoryFromAPI(serverRoundTrip(t, in), nil); !reflect.DeepEqual(imported, m) {
			t.Errorf("%s: imported\n%+v\nwant\n%+v", name, imported.Local, m.Local)
		}
	}
	// The JSON sent is the API's.
	var diags diag.Diagnostics
	hm := localRepository(home)
	data, _ := json.Marshal(hm.toAPI(ctx, nil, &diags).Local)
	var sent map[string]any
	_ = json.Unmarshal(data, &sent)
	if rp, ok := sent["replication"].(map[string]any); !ok || rp["enabled"] != true || len(rp["peers"].([]any)) != 2 {
		t.Errorf("sent %s", data)
	}
}

// The server keeps a replication block as it was set: off, with no peers or an empty list of them, reads back as
// the block (replication = {} or { enabled = false }, as the schema's defaults fill them), with no update after an
// import; no block reads back as none.
func TestReplicationOffImported(t *testing.T) {
	want := &replicationModel{Enabled: types.BoolValue(false), Peers: setOf(nil)}
	for _, peers := range []*[]string{nil, {}} {
		api := &apimodel.Repository{Name: "r1", Format: "generic", Kind: "local", Description: ptrTo("")}
		rp := ensure(&ensure(&api.Local).Replication)
		rp.Enabled, rp.Peers = ptrTo(false), peers
		for _, prior := range []*repositoryModel{nil, {Description: types.StringNull(), AnonymousRead: types.BoolNull(),
			Local: &localModel{Replication: want}}} {
			if got := repositoryFromAPI(api, prior); got.Local == nil || !reflect.DeepEqual(got.Local.Replication, want) {
				t.Errorf("peers %v, prior %v: local %+v", peers, prior, got.Local)
			}
		}
	}
	api := &apimodel.Repository{Name: "r1", Format: "generic", Kind: "local", Description: ptrTo("")}
	ensure(&api.Local).AllowOverwrite = ptrTo(false)
	if got := repositoryFromAPI(api, nil); got.Local != nil {
		t.Errorf("no replication: local %+v", got.Local)
	}
}

// A replica's new state keeps the planned values of what it copies from its home, whatever the server answers:
// replication may have copied new ones since the plan.
func TestKeepPlannedHomeFields(t *testing.T) {
	l := emptyLocal()
	l.Replica = &replicaModel{Peer: types.StringValue("hq"), Repository: types.StringNull(),
		Include: types.ListNull(types.StringType), Exclude: types.ListNull(types.StringType)}
	l.MaxUploadSize = types.Int64Value(10)
	plan := localRepository(l)
	plan.Description = types.StringValue("The home")
	api := &apimodel.Repository{Name: "r1", Format: "generic", Kind: "local", Description: ptrTo("The home, v2")}
	al := ensure(&api.Local)
	al.MaxUploadSize, al.AllowOverwrite = ptrTo(int64(20)), ptrTo(true)
	al.OverwriteRules = &[]apimodel.OverwriteRule{{Pattern: "**", Allow: true}}
	ensure(&al.Replica).Peer = "hq"
	state := repositoryFromAPI(api, &plan)
	keepPlannedHomeFields(&state, &plan)
	if !reflect.DeepEqual(state, plan) {
		t.Errorf("state\n%+v\nwant the plan\n%+v", state.Local, plan.Local)
	}
	// Not a replica: the server's answer stands.
	plain := localRepository(emptyLocal())
	state = repositoryFromAPI(api, &plain)
	state.Local.Replica = nil
	got := state
	keepPlannedHomeFields(&got, &plain)
	if !reflect.DeepEqual(got, state) {
		t.Error("changed the state of an ordinary repository")
	}
}

// repoValues builds values of stashyard_repository for the planner.
type repoValues struct {
	p                    *planner
	local, replica, repl tftypes.Object
}

func newRepoValues(t *testing.T) *repoValues {
	p := newPlanner(t, "stashyard_repository")
	local := p.typ.AttributeTypes["local"].(tftypes.Object)
	return &repoValues{p: p, local: local, replica: local.AttributeTypes["replica"].(tftypes.Object),
		repl: local.AttributeTypes["replication"].(tftypes.Object)}
}

func (v *repoValues) strList(s ...string) tftypes.Value {
	vals := []tftypes.Value{}
	for _, e := range s {
		vals = append(vals, v.p.str(e))
	}
	return tftypes.NewValue(tftypes.List{ElementType: tftypes.String}, vals)
}

// repo is a local repository's attributes, with local's attributes; replica, if not nil, its local.replica.
func (v *repoValues) repo(top, local map[string]tftypes.Value, replica map[string]tftypes.Value) map[string]tftypes.Value {
	out := map[string]tftypes.Value{"name": v.p.str("r1"), "format": v.p.str("generic"), "type": v.p.str("local")}
	maps.Copy(out, top)
	if local != nil || replica != nil {
		l := maps.Clone(local)
		if l == nil {
			l = map[string]tftypes.Value{}
		}
		if replica != nil {
			l["replica"] = withNulls(v.replica, replica)
		}
		out["local"] = withNulls(v.local, l)
	}
	return out
}

func (v *repoValues) validate(t *testing.T, config map[string]tftypes.Value) string {
	t.Helper()
	d, err := tfprotov6.NewDynamicValue(v.p.typ, withNulls(v.p.typ, config))
	if err != nil {
		t.Fatal(err)
	}
	resp, err := v.p.srv.ValidateResourceConfig(context.Background(), &tfprotov6.ValidateResourceConfigRequest{
		TypeName: "stashyard_repository", Config: &d})
	if err != nil {
		t.Fatal(err)
	}
	return diagnostics(resp.Diagnostics)
}

// planned returns the planned value at the attribute path steps.
func planned(t *testing.T, v *repoValues, resp *tfprotov6.PlanResourceChangeResponse, steps ...string) tftypes.Value {
	t.Helper()
	if len(resp.Diagnostics) > 0 {
		t.Fatalf("plan: %s", diagnostics(resp.Diagnostics))
	}
	val, err := resp.PlannedState.Unmarshal(v.p.typ)
	if err != nil {
		t.Fatal(err)
	}
	p := tftypes.NewAttributePath()
	for _, s := range steps {
		p = p.WithAttributeName(s)
	}
	got, _, err := tftypes.WalkAttributePath(val, p)
	if err != nil {
		t.Fatal(err)
	}
	return got.(tftypes.Value)
}

// A replica's fields copied from its home keep the home's values (the state's) when the configuration leaves them
// out, so there is no plan to remove them; on an ordinary repository they are cleared as before.
func TestReplicaHomeFieldsPlan(t *testing.T) {
	v := newRepoValues(t)
	p := v.p
	replica := map[string]tftypes.Value{"peer": p.str("hq")}
	homeValues := map[string]tftypes.Value{"allow_overwrite": p.boolean(true),
		"max_upload_size": tftypes.NewValue(tftypes.Number, 1024), "distribution": p.str("debian:12")}
	state := v.repo(map[string]tftypes.Value{"id": p.str("r1"), "description": p.str("From the home")}, homeValues, replica)
	config := v.repo(nil, nil, replica)

	resp := p.plan(state, config, nil)
	if got := planned(t, v, resp, "description"); !got.Equal(p.str("From the home")) {
		t.Errorf("replica description planned %v", got)
	}
	for k, want := range homeValues {
		if got := planned(t, v, resp, "local", k); !got.Equal(want) {
			t.Errorf("replica local.%s planned %v, want %v", k, got, want)
		}
	}
	if r := replaces(resp); len(r) > 0 {
		t.Errorf("replaced for %v", r)
	}
	// A change of the peer, the repository at the home or the filters is made in place, keeping the home's values.
	resp = p.plan(state, v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("hq2"), "repository": p.str("libs"),
		"include": v.strList("releases/**")}), nil)
	if r := replaces(resp); len(r) > 0 || !planned(t, v, resp, "description").Equal(p.str("From the home")) {
		t.Errorf("peer change: replaced for %v", r)
	}

	// An ordinary repository: left out is cleared.
	plain := v.repo(map[string]tftypes.Value{"id": p.str("r1"), "description": p.str("Old")}, homeValues, nil)
	resp = p.plan(plain, v.repo(nil, map[string]tftypes.Value{}, nil), nil)
	if got := planned(t, v, resp, "description"); !got.IsNull() {
		t.Errorf("plain description planned %v", got)
	}
	for k := range homeValues {
		if got := planned(t, v, resp, "local", k); !got.IsNull() {
			t.Errorf("plain local.%s planned %v", k, got)
		}
	}
	// Becoming a replica: nothing to keep yet.
	resp = p.plan(plain, config, nil)
	if got := planned(t, v, resp, "description"); !got.IsNull() || len(replaces(resp)) > 0 {
		t.Errorf("new replica description planned %v, replaced for %v", got, replaces(resp))
	}
	// A new replica.
	resp = p.plan(nil, config, nil)
	if got := planned(t, v, resp, "local", "allow_overwrite"); !got.IsNull() {
		t.Errorf("created replica allow_overwrite planned %v", got)
	}

	// A replica stays one: removing local.replica, or local, replaces the repository.
	for name, cfg := range map[string]map[string]tftypes.Value{
		"no replica": v.repo(nil, map[string]tftypes.Value{}, nil), "no local": v.repo(nil, nil, nil)} {
		resp = p.plan(state, cfg, nil)
		if len(resp.Diagnostics) > 0 || !slices.Contains(replaces(resp), "local") {
			t.Errorf("%s: replaced for %v; %s", name, replaces(resp), diagnostics(resp.Diagnostics))
		}
	}
}

// What the server refuses, or ignores, on a replica is refused in the plan.
func TestReplicaValidation(t *testing.T) {
	v := newRepoValues(t)
	p := v.p
	replica := map[string]tftypes.Value{"peer": p.str("hq")}
	enabled := func(b bool) map[string]tftypes.Value {
		return map[string]tftypes.Value{"replication": withNulls(v.repl, map[string]tftypes.Value{"enabled": p.boolean(b)})}
	}
	for name, tc := range map[string]struct {
		config map[string]tftypes.Value
		want   string
	}{
		"replica":                     {v.repo(nil, nil, replica), ""},
		"replica, replication off":    {v.repo(nil, enabled(false), replica), ""},
		"replica with replication on": {v.repo(nil, enabled(true), replica), "Replication on a replica"},
		"replica with a description":  {v.repo(map[string]tftypes.Value{"description": p.str("d")}, nil, replica), "Copied from the home"},
		"replica with an upload size": {v.repo(nil, map[string]tftypes.Value{"max_upload_size": tftypes.NewValue(tftypes.Number, 1)}, replica), "Copied from the home"},
		"home": {v.repo(map[string]tftypes.Value{"description": p.str("d")}, map[string]tftypes.Value{
			"replication": withNulls(v.repl, map[string]tftypes.Value{"enabled": p.boolean(true), "peers": p.strSet("dr-west", "a1")})}, nil), ""},
		"bad peer":         {v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("HQ")}), "must name a replication peer"},
		"bad granted peer": {v.repo(nil, map[string]tftypes.Value{"replication": withNulls(v.repl, map[string]tftypes.Value{"peers": p.strSet("dr_west")})}, nil), "must name a replication peer"},
		"bad home name":    {v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("hq"), "repository": p.str("Libs")}), "must be a repository name"},
		"bad include":      {v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("hq"), "include": v.strList("**.jar")}), "whole path segment"},
		"empty exclude":    {v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("hq"), "exclude": v.strList("")}), "must not be empty"},
		"good filters":     {v.repo(nil, nil, map[string]tftypes.Value{"peer": p.str("hq"), "include": v.strList("a/**/b", "*.jar"), "exclude": v.strList("**")}), ""},
	} {
		got := v.validate(t, tc.config)
		if (tc.want == "") != (got == "") || !strings.Contains(got, tc.want) {
			t.Errorf("%s: %q, want %q", name, got, tc.want)
		}
	}
}

// The provider's rules are the server's, exactly: PeerNameRE and nameRE in internal/repo (the module's repository
// holds both).
func TestPeerNameRuleIsTheServers(t *testing.T) {
	src, err := os.ReadFile("../../../../internal/repo/repo.go")
	if err != nil {
		t.Fatalf("the server's rules: %v", err)
	}
	for server, ours := range map[string]*regexp.Regexp{"PeerNameRE": peerNameRE, "nameRE": repositoryNameRE} {
		m := regexp.MustCompile("(?m)^var " + server + " = regexp\\.MustCompile\\(`([^`]+)`\\)").FindSubmatch(src)
		if m == nil {
			t.Fatalf("%s not found in internal/repo/repo.go", server)
		}
		if string(m[1]) != ours.String() {
			t.Errorf("the provider's %s differs from the server's %s", ours, m[1])
		}
	}
}

// An update keeps the fields of the server's definition that the provider does not manage, and clears those it
// manages and the configuration left out.
func TestPreserveUnmanaged(t *testing.T) {
	ctx := context.Background()
	var cur map[string]any
	if err := json.Unmarshal([]byte(`{
		"name": "r1", "format": "generic", "kind": "local", "description": "old", "anonymousRead": true,
		"futureTop": {"a": 1},
		"local": {
			"allowOverwrite": true, "futureLocal": "keep",
			"quota": {"hardBytes": 10, "futureQuota": 1},
			"replication": {"enabled": true, "peers": ["dr-west"], "futureReplication": "keep"}
		},
		"vulnerabilities": {"mode": "block", "futureVuln": true},
		"createdAt": "2026-01-01T00:00:00Z"
	}`), &cur); err != nil {
		t.Fatal(err)
	}
	l := emptyLocal()
	l.Replication = &replicationModel{Enabled: types.BoolValue(true), Peers: setOf([]string{"dr-east"})}
	m := localRepository(l)
	m.Description = types.StringValue("new")
	var diags diag.Diagnostics
	body, err := preserveUnmanaged(m.toAPI(ctx, nil, &diags), cur)
	if err != nil || diags.HasError() {
		t.Fatal(err, diags)
	}
	data, _ := json.Marshal(body)
	var got map[string]any
	_ = json.Unmarshal(data, &got)
	local := got["local"].(map[string]any)
	switch {
	case got["description"] != "new", got["anonymousRead"] != false, got["futureTop"] == nil:
		t.Errorf("top level: %s", data)
	case local["futureLocal"] != "keep", local["allowOverwrite"] != nil, local["quota"] != nil:
		t.Errorf("local: %s", data)
	case got["vulnerabilities"] != nil:
		t.Errorf("vulnerabilities removed from the configuration kept: %s", data)
	}
	rp := local["replication"].(map[string]any)
	if rp["futureReplication"] != "keep" || rp["enabled"] != true || !reflect.DeepEqual(rp["peers"], []any{"dr-east"}) {
		t.Errorf("replication: %s", data)
	}

	// Without a local block in the configuration, local's unmanaged fields are still kept; managed ones are not.
	bare := localRepository(nil)
	body, err = preserveUnmanaged(bare.toAPI(ctx, nil, &diags), cur)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(body["local"], map[string]any{"futureLocal": "keep"}) {
		t.Errorf("no local block: %v", body["local"])
	}
}

// Integers above 2^53, which a float64 would round, go back to the server exactly: the server's own and the
// configured ones.
func TestPreserveUnmanagedBigNumbers(t *testing.T) {
	ctx := context.Background()
	cur, err := client.DecodeDocument([]byte(`{"name": "r1", "format": "generic", "kind": "local",
		"local": {"maxUploadSize": 9007199254740993, "futureSize": 9223372036854775807}}`))
	if err != nil {
		t.Fatal(err)
	}
	l := emptyLocal()
	l.MaxUploadSize = types.Int64Value(9007199254740993)
	l.Quota = &quotaModel{SoftBytes: types.Int64Null(), HardBytes: types.Int64Value(9223372036854775807),
		SoftArtifacts: types.Int64Null(), HardArtifacts: types.Int64Null()}
	m := localRepository(l)
	var diags diag.Diagnostics
	body, err := preserveUnmanaged(m.toAPI(ctx, nil, &diags), cur)
	if err != nil {
		t.Fatal(err)
	}
	data, _ := json.Marshal(body)
	for _, want := range []string{`"maxUploadSize":9007199254740993`, `"futureSize":9223372036854775807`,
		`"hardBytes":9223372036854775807`} {
		if !strings.Contains(string(data), want) {
			t.Errorf("sent %s, want %s in it", data, want)
		}
	}
}

// Every field named in managedRepositoryFields is one of the API models': a misspelt name would be kept by updates
// rather than managed.
func TestManagedRepositoryFieldsExist(t *testing.T) {
	checkManagedFields(t, reflect.TypeFor[apimodel.Repository](), managedRepositoryFields)
}

// checkManagedFields fails for each name of tree that is not a field (a JSON name) of typ.
func checkManagedFields(t *testing.T, root reflect.Type, tree fieldTree) {
	t.Helper()
	var check func(prefix string, typ reflect.Type, tree fieldTree)
	check = func(prefix string, typ reflect.Type, tree fieldTree) {
		for typ.Kind() == reflect.Pointer || typ.Kind() == reflect.Slice {
			typ = typ.Elem()
		}
		fields := map[string]reflect.Type{}
		for i := range typ.NumField() {
			f := typ.Field(i)
			fields[strings.Split(f.Tag.Get("json"), ",")[0]] = f.Type
		}
		for k, sub := range tree {
			ft, ok := fields[k]
			if !ok {
				t.Errorf("%s%s is not a field of the API model", prefix, k)
				continue
			}
			if sub != nil {
				check(prefix+k+".", ft, sub)
			}
		}
	}
	check("", root, tree)
}
