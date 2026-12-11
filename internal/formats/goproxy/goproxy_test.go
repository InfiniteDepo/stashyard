// SPDX-License-Identifier: Apache-2.0

package goproxy

import "testing"

func TestVersions(t *testing.T) {
	for v, want := range map[string]bool{"v1.2.3": true, "v1.2.3-pre.1": true, "v2.0.0+incompatible": true,
		"v0.0.0-20260101000000-abcdefabcdef": true, "v1.2": false, "1.2.3": false, "v1.2.3+meta": false, "master": false} {
		if canonical(v) != want {
			t.Errorf("canonical(%q) = %v", v, !want)
		}
	}
	for want, vs := range map[string][]string{
		"v1.10.0":                            {"v1.2.0", "v1.10.0", "v2.0.0-rc1", "v1.9.9-0.20260101000000-abcdefabcdef"},
		"v2.0.0-rc1":                         {"v2.0.0-rc1", "v1.0.0-beta"},
		"v0.0.0-20260102000000-abcdefabcdef": {"v0.0.0-20260101000000-abcdefabcdef", "v0.0.0-20260102000000-abcdefabcdef"},
		"":                                   nil,
	} {
		if got := pickLatest(vs); got != want {
			t.Errorf("pickLatest(%v) = %q, want %q", vs, got, want)
		}
	}
}

func TestSumdbPaths(t *testing.T) {
	for p, want := range map[string]bool{"supported": true, "latest": true, "lookup/github.com/!azure/x@v1.0.0": true,
		"tile/8/0/x123/456": true, "tile/8/data/000.p/12": true, "tile/8/0/../../x": false, "lookup/x": false,
		"other": false} {
		if sumdbPathRE.MatchString(p) != want {
			t.Errorf("sumdb path %q accepted = %v", p, !want)
		}
	}
	if !fullTileRE.MatchString("tile/8/1/x001/117") || fullTileRE.MatchString("tile/8/1/x001/119.p/222") {
		t.Error("full tile detection")
	}
	if got := (mod{path: "github.com/Azure/sdk"}).purl("v1.0.0"); got != "pkg:golang/github.com/Azure/sdk@v1.0.0" {
		t.Errorf("purl = %s", got)
	}
}
