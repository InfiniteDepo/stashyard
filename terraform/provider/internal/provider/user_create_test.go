// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

// A user created with disabled = true is disabled by a second request. If that one fails, the user exists: it is
// in the new state (Terraform keeps it as tainted) along with the error, not lost.
func TestUserCreateKeepsTheUserWhenDisablingFails(t *testing.T) {
	ctx := context.Background()
	fake := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/users":
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]any{"username": "u1", "kind": "user", "source": "local"})
		case r.Method == http.MethodPatch && r.URL.Path == "/api/v1/users/u1":
			w.Header().Set("X-Request-Id", "req-9")
			w.WriteHeader(http.StatusInternalServerError)
			_, _ = w.Write([]byte(`{"error":"internal error"}`))
		default:
			t.Errorf("unexpected %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer fake.Close()

	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := srv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	boolean := func(b bool) tftypes.Value { return tftypes.NewValue(tftypes.Bool, b) }

	pt := schemas.Provider.ValueType().(tftypes.Object)
	pcfg, err := tfprotov6.NewDynamicValue(pt, withNulls(pt, map[string]tftypes.Value{
		"url": str(fake.URL), "username": str("admin"), "password": str("local-dev-password"),
		"max_retries": tftypes.NewValue(tftypes.Number, 0),
	}))
	if err != nil {
		t.Fatal(err)
	}
	cresp, err := srv.ConfigureProvider(ctx, &tfprotov6.ConfigureProviderRequest{Config: &pcfg})
	if err != nil || len(cresp.Diagnostics) > 0 {
		t.Fatalf("configure: %v %v", err, cresp.Diagnostics)
	}

	ut := schemas.ResourceSchemas["stashyard_user"].ValueType().(tftypes.Object)
	set := map[string]tftypes.Value{"username": str("u1"), "disabled": boolean(true), "admin": boolean(false), "kind": str("user")}
	config := withNulls(ut, set)
	planned := map[string]tftypes.Value{}
	for k, v := range set {
		planned[k] = v
	}
	for _, k := range []string{"id", "display_name", "email", "source", "groups", "password_set"} {
		planned[k] = tftypes.NewValue(ut.AttributeTypes[k], tftypes.UnknownValue)
	}
	dv := func(v tftypes.Value) *tfprotov6.DynamicValue {
		d, err := tfprotov6.NewDynamicValue(ut, v)
		if err != nil {
			t.Fatal(err)
		}
		return &d
	}
	resp, err := srv.ApplyResourceChange(ctx, &tfprotov6.ApplyResourceChangeRequest{
		TypeName: "stashyard_user", PriorState: dv(tftypes.NewValue(ut, nil)), PlannedState: dv(withNulls(ut, planned)),
		Config: dv(config),
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(resp.Diagnostics) != 1 || resp.Diagnostics[0].Summary != "Disabling the user" {
		t.Errorf("diagnostics %+v", resp.Diagnostics)
	}
	state, err := resp.NewState.Unmarshal(ut)
	if err != nil {
		t.Fatal(err)
	}
	var attrs map[string]tftypes.Value
	if state.IsNull() || state.As(&attrs) != nil {
		t.Fatalf("the created user is not in the new state: %v", state)
	}
	var username string
	if err := attrs["username"].As(&username); err != nil || username != "u1" {
		t.Errorf("username %q %v", username, err)
	}
}
