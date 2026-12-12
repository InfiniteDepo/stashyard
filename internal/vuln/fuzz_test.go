// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"encoding/json"
	"testing"
)

func FuzzParsePURL(f *testing.F) {
	for _, s := range []string{"pkg:npm/lodash@4.17.20", "pkg:npm/%40types/node@1", "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParsePURL(s) })
}

func FuzzParseCondaVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.0rc1", "2!1.0.post1", "1.0_dev", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseCondaVersion(s) })
}

// FuzzOSVRecord decodes an OSV record as the feed import does, rates it, and matches a version against each
// affected package (Affected.Match, and through it matchRange).
func FuzzOSVRecord(f *testing.F) {
	for _, c := range []struct{ rec, version string }{
		{`{"id":"GHSA-35jh-r3h4-6jhm","modified":"2026-01-02T00:00:00Z","summary":"Command injection in lodash",
			"severity":[{"type":"CVSS_V3","score":"CVSS:3.1/AV:N/AC:L/PR:H/UI:N/S:U/C:H/I:H/A:H"}],
			"affected":[{"package":{"ecosystem":"npm","name":"lodash"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"4.17.21"}]}]}],
			"database_specific":{"severity":"HIGH"}}`, "4.17.20"},
		{`{"id":"PYSEC-2018-28","modified":"2026-01-02T00:00:00Z","affected":[{"package":{"ecosystem":"PyPI","name":"requests"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"2.20.0"}]}],"versions":["2.19.1"]}]}`, "2.19.1"},
		{`{"id":"GHSA-jfh8-c2jp-5v3q","modified":"2026-01-02T00:00:00Z","affected":[{"package":{"ecosystem":"Maven",
			"name":"org.apache.logging.log4j:log4j-core"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"2.13.0"},
			{"fixed":"2.15.0"},{"introduced":"2.0-beta9"},{"last_affected":"2.12.1"}]}]}]}`, "2.14.1"},
		{`{"id":"GO-2024-0001","modified":"2026-01-02T00:00:00Z","affected":[{"package":{"ecosystem":"Go","name":"example.org/mod"},
			"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"limit":"1.2.0"}]}],
			"ecosystem_specific":{"severity":"MODERATE"}}]}`, "v1.1.0"},
		{`{"id":"DEBIAN-1","affected":[{"package":{"ecosystem":"Debian:12","name":"openssl"},
			"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"3.0.11-1~deb12u2"}]}]}]}`, "3.0.11-1"},
	} {
		f.Add([]byte(c.rec), c.version)
	}
	f.Fuzz(func(t *testing.T, b []byte, version string) {
		var rec osvRecord
		if json.Unmarshal(b, &rec) != nil {
			return
		}
		_, _ = recordSeverity(rec.Severity, rec.DatabaseSpecific)
		for _, a := range rec.Affected {
			_, _ = recordSeverity(a.Severity, a.EcosystemSpecific)
			af := Affected{Ecosystem: a.Package.Ecosystem, Name: NormalizeName(a.Package.Ecosystem, a.Package.Name),
				Ranges: a.Ranges, Versions: a.Versions}
			_, _ = af.Match(version)
		}
	})
}

// FuzzMatchRange evaluates range events directly, with each ecosystem's comparer.
func FuzzMatchRange(f *testing.F) {
	f.Add("npm", `[{"introduced":"0"},{"fixed":"4.17.21"}]`, "4.17.20")
	f.Add("PyPI", `[{"introduced":"1.0"},{"last_affected":"2.0"}]`, "2.0.post1")
	f.Add("Maven", `[{"introduced":"2.0-beta9"},{"fixed":"2.15.0"}]`, "2.14.1")
	f.Add("Debian", `[{"introduced":"0"},{"fixed":"1:2.3-4"}]`, "1:2.3-3")
	f.Add("RubyGems", `[{"introduced":"0"},{"limit":"7.0"}]`, "6.1.7.3")
	f.Fuzz(func(t *testing.T, eco, events, version string) {
		var ev []RangeEvent
		if json.Unmarshal([]byte(events), &ev) != nil {
			return
		}
		cmp := comparerFor(eco)
		in, fixed := matchRange(cmp, ev, version)
		if !in && len(fixed) > 0 {
			t.Errorf("matchRange(%s, %s, %q): unaffected, with fixes %v", eco, events, version, fixed)
		}
		// A fix to suggest is a version above the one asked about.
		for _, x := range fixed {
			if c, ok := cmp(x, version); !ok || c <= 0 {
				t.Errorf("matchRange(%s, %s, %q): fix %q is not above the version", eco, events, version, x)
			}
		}
	})
}
