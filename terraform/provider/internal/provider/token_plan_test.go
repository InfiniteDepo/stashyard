// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
	"time"

	"github.com/hashicorp/terraform-plugin-framework/types"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// Removing a restriction from the configuration replaces the key, which would otherwise keep it: the attributes are
// Optional and Computed, so a null in the configuration plans the state's value. A restriction the configuration
// never set (the server's, when the provider's own key is limited) and an imported key's are left alone.
func TestTokenRestrictionRemovedReplaces(t *testing.T) {
	p := newPlanner(t, "stashyard_api_token")
	state := map[string]tftypes.Value{
		"id": p.str("7"), "name": p.str("ci"), "repositories": p.strSet("r1"), "read_only": p.boolean(true),
		"never_expires": p.boolean(true), "expires_at": p.str(""), "owner": p.str("admin"), "hint": p.str("sy_ab"),
		"secret": p.str("sy_secret"),
	}
	full := map[string]tftypes.Value{"name": p.str("ci"), "repositories": p.strSet("r1"), "read_only": p.boolean(true),
		"never_expires": p.boolean(true)}
	all := `["repositories","read_only","never_expires"]`
	for _, tc := range []struct {
		name    string
		remove  string
		private []byte
		want    []string
	}{
		{"nothing removed", "", private(map[string]string{privateConfigured: all}), nil},
		{"repositories removed", "repositories", private(map[string]string{privateConfigured: all}), []string{"repositories"}},
		{"read_only removed", "read_only", private(map[string]string{privateConfigured: all}), []string{"read_only"}},
		{"never_expires removed", "never_expires", private(map[string]string{privateConfigured: all}), []string{"never_expires"}},
		// The server's values (the provider's own key is limited): the configuration never set them.
		{"never configured", "read_only", private(map[string]string{privateConfigured: `["repositories"]`}), nil},
		{"imported", "read_only", private(map[string]string{privateImported: "1"}), nil},
		{"imported and recorded", "read_only", private(map[string]string{privateImported: "1", privateConfigured: all}), nil},
		{"no record", "read_only", nil, nil},
	} {
		config := map[string]tftypes.Value{}
		for k, v := range full {
			if k != tc.remove {
				config[k] = v
			}
		}
		resp := p.plan(state, config, tc.private)
		if len(resp.Diagnostics) > 0 {
			t.Fatalf("%s: %s", tc.name, diagnostics(resp.Diagnostics))
		}
		if got := replaces(resp); !slices.Equal(got, tc.want) {
			t.Errorf("%s: replaced for %v, want %v", tc.name, got, tc.want)
		}
	}
	// A removed value that restricts nothing (false, an empty list) is what the server decides: no replacement.
	open := map[string]tftypes.Value{}
	for k, v := range state {
		open[k] = v
	}
	open["repositories"], open["read_only"], open["never_expires"] = p.strSet(), p.boolean(false), p.boolean(false)
	if resp := p.plan(open, map[string]tftypes.Value{"name": p.str("ci")},
		private(map[string]string{privateConfigured: all})); len(resp.RequiresReplace) > 0 || len(resp.Diagnostics) > 0 {
		t.Errorf("unrestricted key: replaced for %v; %s", replaces(resp), diagnostics(resp.Diagnostics))
	}
}

// The imported flag clears without an Update: Read moves it a stage at a time (nextImportStage), so it lasts
// through the plans before the first apply after the import, and is gone after the refresh that follows.
func TestTokenImportedFlagClears(t *testing.T) {
	ctx := context.Background()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet || r.URL.Path != "/api/v1/tokens" {
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{"tokens": []map[string]any{{"id": 7, "name": "ci", "owner": "admin",
			"hint": "sy_ab", "readOnly": false, "repositories": []string{}}}})
	}))
	defer fake.Close()
	p := newPlanner(t, "stashyard_api_token")
	schemas, err := p.srv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	pt := schemas.Provider.ValueType().(tftypes.Object)
	pcfg, err := tfprotov6.NewDynamicValue(pt, withNulls(pt, map[string]tftypes.Value{
		"url": p.str(fake.URL), "token": p.str("sy_test"), "max_retries": tftypes.NewValue(tftypes.Number, 0),
	}))
	if err != nil {
		t.Fatal(err)
	}
	if resp, err := p.srv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &pcfg}); err != nil || len(resp.Diagnostics) > 0 {
		t.Fatalf("configure: %v %s", err, diagnostics(resp.Diagnostics))
	}
	state, err := tfprotov6.NewDynamicValue(p.typ, withNulls(p.typ, map[string]tftypes.Value{"id": p.str("7")}))
	if err != nil {
		t.Fatal(err)
	}
	priv := private(map[string]string{privateImported: "1"})
	for i, want := range []string{"2", "3", "", ""} {
		resp, err := p.srv.ReadResource(ctx, &tfprotov6.ReadResourceRequest{TypeName: "stashyard_api_token",
			CurrentState: &state, Private: priv})
		if err != nil || len(resp.Diagnostics) > 0 {
			t.Fatalf("read %d: %v %s", i, err, diagnostics(resp.Diagnostics))
		}
		var m map[string][]byte
		if len(resp.Private) > 0 {
			if err := json.Unmarshal(resp.Private, &m); err != nil {
				t.Fatal(err)
			}
		}
		if got := string(m[privateImported]); got != want {
			t.Errorf("read %d: imported %q, want %q", i, got, want)
		}
		state, priv = *resp.NewState, resp.Private
	}
	// While it is set, the first expires_in after the import is no replacement; once cleared, it is.
	for flag, want := range map[string][]string{"3": nil, "": {"expires_in"}} {
		kv := map[string]string{}
		if flag != "" {
			kv[privateImported] = flag
		}
		resp := p.plan(map[string]tftypes.Value{"id": p.str("7"), "name": p.str("ci"), "repositories": p.strSet(),
			"read_only": p.boolean(false), "never_expires": p.boolean(true), "expires_at": p.str(""), "owner": p.str("admin"),
			"hint": p.str("sy_ab")}, map[string]tftypes.Value{"name": p.str("ci"), "expires_in": p.str("30d")}, private(kv))
		if got := replaces(resp); !slices.Equal(got, want) {
			t.Errorf("imported %q: replaced for %v, want %v", flag, got, want)
		}
	}
}

// A key counts as expired, and is replaced, only five minutes after its expires_at: the server judges expiry by its
// own clock, and a client clock running ahead would otherwise replace (and revoke) a key the server still takes.
func TestTokenExpiryAllowsForClockSkew(t *testing.T) {
	at := time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)
	exp := types.StringValue(at.Format(time.RFC3339))
	for _, tc := range []struct {
		now  time.Time
		want bool
	}{
		{at.Add(-time.Minute), false},
		{at, false},
		{at.Add(time.Minute), false},
		{at.Add(5 * time.Minute), false},
		{at.Add(5*time.Minute + time.Second), true},
		{at.Add(24 * time.Hour), true},
	} {
		if got := expired(exp, tc.now); got != tc.want {
			t.Errorf("%v after expires_at: expired %v, want %v", tc.now.Sub(at), got, tc.want)
		}
	}
	if expired(types.StringValue(""), at) {
		t.Error("a key without expiry expired")
	}
	// Through the plan: a key a minute past its expires_at is kept, one an hour past it is replaced.
	p := newPlanner(t, "stashyard_api_token")
	for age, want := range map[time.Duration]bool{time.Minute: false, time.Hour: true} {
		resp := p.plan(map[string]tftypes.Value{"id": p.str("7"), "name": p.str("ci"), "repositories": p.strSet(),
			"read_only": p.boolean(false), "never_expires": p.boolean(false), "owner": p.str("admin"), "hint": p.str("sy_ab"),
			"expires_at": p.str(time.Now().Add(-age).UTC().Format(time.RFC3339))},
			map[string]tftypes.Value{"name": p.str("ci")}, nil)
		if got := slices.Contains(replaces(resp), "expires_at"); got != want {
			t.Errorf("%v past expires_at: replaced %v, want %v; %s", age, got, want, diagnostics(resp.Diagnostics))
		}
	}
}
