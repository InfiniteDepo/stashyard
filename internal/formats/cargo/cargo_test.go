// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"encoding/json"
	"testing"
)

func TestIndexPath(t *testing.T) {
	for name, want := range map[string]string{"a": "1/a", "ab": "2/ab", "abc": "3/a/abc", "Serde": "se/rd/serde", "cargo-x": "ca/rg/cargo-x"} {
		if got := indexPath(name); got != want {
			t.Errorf("indexPath(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestVersion(t *testing.T) {
	for in, want := range map[string]string{"1.2.3": "1.2.3", "1.0.0-alpha.1": "1.0.0-alpha.1", "1.0.0+build.5": "1.0.0", "0.1.0-rc.1+x": "0.1.0-rc.1"} {
		if got, ok := version(in); !ok || got != want {
			t.Errorf("version(%q) = %q, %v", in, got, ok)
		}
	}
	for _, in := range []string{"1.2", "v1.2.3", "01.2.3", "1.2.3-", "", "1.2.3+"} {
		if got, ok := version(in); ok {
			t.Errorf("version(%q) = %q, want invalid", in, got)
		}
	}
}

func TestToEntry(t *testing.T) {
	var pm publishMeta
	if err := json.Unmarshal([]byte(`{"name":"my-crate","vers":"1.0.0","features":{"default":["std"],"std":[],"json":["dep:serde_json"]},
		"deps":[{"name":"serde","version_req":"^1","features":["derive"],"optional":false,"default_features":true,"target":null,"kind":"normal",
		"registry":"https://github.com/rust-lang/crates.io-index","explicit_name_in_toml":null},
		{"name":"serde_json","version_req":"^1","optional":true,"default_features":true,"kind":"normal","explicit_name_in_toml":"json_lib"},
		{"name":"tempfile","version_req":"^3","default_features":true,"kind":"dev"}]}`), &pm); err != nil {
		t.Fatal(err)
	}
	e, err := pm.toEntry("ab")
	if err != nil {
		t.Fatal(err)
	}
	if e.V != 2 || len(e.Features2["json"]) != 1 || len(e.Features) != 2 || e.Cksum != "ab" {
		t.Errorf("features: %+v", e)
	}
	if e.Deps[0].Registry == nil || e.Deps[1].Name != "json_lib" || e.Deps[1].Package == nil || *e.Deps[1].Package != "serde_json" ||
		e.Deps[2].Kind != "dev" || e.Deps[2].Features == nil {
		t.Errorf("deps: %+v", e.Deps)
	}
	b, _ := json.Marshal(e)
	var back map[string]any
	_ = json.Unmarshal(b, &back)
	if _, ok := back["links"]; !ok || back["yanked"] != false {
		t.Errorf("entry JSON = %s", b)
	}
}
