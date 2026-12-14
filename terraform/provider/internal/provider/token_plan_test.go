// SPDX-License-Identifier: Apache-2.0

package provider

import (
	"slices"
	"testing"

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
