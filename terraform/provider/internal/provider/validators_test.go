// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"context"
	"os"
	"regexp"
	"strings"
	"testing"

	"github.com/hashicorp/terraform-plugin-framework/providerserver"
	"github.com/hashicorp/terraform-plugin-go/tfprotov6"
	"github.com/hashicorp/terraform-plugin-go/tftypes"
)

func TestUsernameRule(t *testing.T) {
	for name, ok := range map[string]bool{
		"alice": true, "ci-bot": true, "a.b_c@example.org": true, "a+tag@example.org": true, "0x": true,
		strings.Repeat("a", 256): true,
		"Alice":                  false, "ALICE@EXAMPLE.ORG": false, "": false, "-a": false, ".a": false, "a b": false, "a/b": false,
		strings.Repeat("a", 257): false,
	} {
		if usernameRE.MatchString(name) != ok {
			t.Errorf("%q: valid %v, want %v", name, !ok, ok)
		}
	}
}

// The provider's rule is the server's, exactly: usernameRE in internal/iam (the module's repository holds both).
// The server lower-cases a username before it checks it, so the server's rule is lower case already.
func TestUsernameRuleIsTheServers(t *testing.T) {
	src, err := os.ReadFile("../../../../internal/iam/iam.go")
	if err != nil {
		t.Fatalf("the server's username rule: %v", err)
	}
	m := regexp.MustCompile("(?m)^\\s*usernameRE\\s*=\\s*regexp\\.MustCompile\\(`([^`]+)`\\)").FindSubmatch(src)
	if m == nil {
		t.Fatal("usernameRE not found in internal/iam/iam.go")
	}
	if server := string(m[1]); server != usernameRE.String() {
		t.Errorf("the provider's username rule %s differs from the server's %s", usernameRE, server)
	}
}

// Every attribute that names a user refuses upper case before the server lower-cases it. The configurations go
// through the provider server as Terraform sends them, so the test covers the schema wiring. Required attributes
// the test leaves out are reported and ignored.
func TestUsernamesAreLowerCase(t *testing.T) {
	ctx := context.Background()
	srv, err := providerserver.NewProtocol6WithError(New("test")())()
	if err != nil {
		t.Fatal(err)
	}
	schemas, err := srv.GetProviderSchema(ctx, &tfprotov6.GetProviderSchemaRequest{})
	if err != nil {
		t.Fatal(err)
	}
	str := func(s string) tftypes.Value { return tftypes.NewValue(tftypes.String, s) }
	strSet := func(s ...string) tftypes.Value {
		var v []tftypes.Value
		for _, e := range s {
			v = append(v, str(e))
		}
		return tftypes.NewValue(tftypes.Set{ElementType: tftypes.String}, v)
	}
	grants := func(user string) func(tftypes.Type) tftypes.Value {
		return func(typ tftypes.Type) tftypes.Value {
			obj := typ.(tftypes.Set).ElementType.(tftypes.Object)
			return tftypes.NewValue(typ, []tftypes.Value{withNulls(obj, map[string]tftypes.Value{
				"user": str(user), "actions": strSet("read"),
			})})
		}
	}
	for _, tc := range []struct {
		resource, data bool
		name           string
		attrs          func(user string) map[string]any
	}{
		{resource: true, name: "stashyard_user", attrs: func(u string) map[string]any { return map[string]any{"username": str(u)} }},
		{data: true, name: "stashyard_user", attrs: func(u string) map[string]any { return map[string]any{"username": str(u)} }},
		{resource: true, name: "stashyard_group", attrs: func(u string) map[string]any {
			return map[string]any{"name": str("g1"), "members": strSet("bob", u)}
		}},
		{resource: true, name: "stashyard_permission", attrs: func(u string) map[string]any {
			return map[string]any{"name": str("p1"), "repositories": strSet("*"), "grants": grants(u)}
		}},
		{resource: true, name: "stashyard_ci_trust", attrs: func(u string) map[string]any {
			return map[string]any{"name": str("t1"), "service_account": str(u)}
		}},
		{resource: true, name: "stashyard_service_account_token", attrs: func(u string) map[string]any {
			return map[string]any{"name": str("k1"), "service_account": str(u)}
		}},
	} {
		for user, wantErr := range map[string]bool{"ci-bot": false, "CI-Bot": true} {
			var typ tftypes.Type
			if tc.resource {
				typ = schemas.ResourceSchemas[tc.name].ValueType()
			} else {
				typ = schemas.DataSourceSchemas[tc.name].ValueType()
			}
			obj := typ.(tftypes.Object)
			vals := map[string]tftypes.Value{}
			for k, v := range tc.attrs(user) {
				switch v := v.(type) {
				case tftypes.Value:
					vals[k] = v
				case func(tftypes.Type) tftypes.Value:
					vals[k] = v(obj.AttributeTypes[k])
				}
			}
			cfg, err := tfprotov6.NewDynamicValue(typ, withNulls(obj, vals))
			if err != nil {
				t.Fatal(err)
			}
			var diags []*tfprotov6.Diagnostic
			if tc.resource {
				resp, err := srv.ValidateResourceConfig(ctx, &tfprotov6.ValidateResourceConfigRequest{TypeName: tc.name, Config: &cfg})
				if err != nil {
					t.Fatal(err)
				}
				diags = resp.Diagnostics
			} else {
				resp, err := srv.ValidateDataResourceConfig(ctx, &tfprotov6.ValidateDataResourceConfigRequest{TypeName: tc.name, Config: &cfg})
				if err != nil {
					t.Fatal(err)
				}
				diags = resp.Diagnostics
			}
			var got bool
			for _, d := range diags {
				if strings.Contains(d.Detail, "must be lower case") {
					got = true
				} else if d.Severity == tfprotov6.DiagnosticSeverityError && d.Summary != "Missing Configuration for Required Attribute" {
					t.Errorf("%s %q: unexpected %s: %s", tc.name, user, d.Summary, d.Detail)
				}
			}
			if got != wantErr {
				t.Errorf("%s (resource %v) with %q: refused %v, want %v", tc.name, tc.resource, user, got, wantErr)
			}
		}
	}
}

// withNulls is an object of typ with vals and every other attribute null.
func withNulls(typ tftypes.Object, vals map[string]tftypes.Value) tftypes.Value {
	all := map[string]tftypes.Value{}
	for k, t := range typ.AttributeTypes {
		if v, ok := vals[k]; ok {
			all[k] = v
		} else {
			all[k] = tftypes.NewValue(t, nil)
		}
	}
	return tftypes.NewValue(typ, all)
}
