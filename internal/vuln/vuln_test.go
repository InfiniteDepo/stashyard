// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestParsePURL(t *testing.T) {
	ok := map[string]Package{
		"pkg:npm/lodash@4.17.20":                                     {Ecosystem: "npm", Name: "lodash", Version: "4.17.20"},
		"pkg:npm/%40babel/core@7.0.0":                                {Ecosystem: "npm", Name: "@babel/core", Version: "7.0.0"},
		"pkg:pypi/Django_REST.framework@3.0":                         {Ecosystem: "PyPI", Name: "django-rest-framework", Version: "3.0"},
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1":       {Ecosystem: "Maven", Name: "org.apache.logging.log4j:log4j-core", Version: "2.14.1"},
		"pkg:golang/github.com/example-org/example-repo@v1.2.3":      {Ecosystem: "Go", Name: "github.com/example-org/example-repo", Version: "v1.2.3"},
		"pkg:nuget/Newtonsoft.Json@12.0.1":                           {Ecosystem: "NuGet", Name: "newtonsoft.json", Version: "12.0.1"},
		"pkg:cargo/serde@1.0.0":                                      {Ecosystem: "crates.io", Name: "serde", Version: "1.0.0"},
		"pkg:composer/Example/Lib@1.0.0":                             {Ecosystem: "Packagist", Name: "example/lib", Version: "1.0.0"},
		"pkg:gem/rails@7.0.0":                                        {Ecosystem: "RubyGems", Name: "rails", Version: "7.0.0"},
		"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12":           {Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1"},
		"pkg:deb/debian/openssl@1.1.1n-0?distro=bullseye":            {Ecosystem: "Debian:11", Name: "openssl", Version: "1.1.1n-0"},
		"pkg:deb/ubuntu/openssl@3.0.2-0ubuntu1?distro=ubuntu-22.04":  {Ecosystem: "Ubuntu:22.04", Name: "openssl", Version: "3.0.2-0ubuntu1"},
		"pkg:apk/alpine/openssl@3.1.4-r0?distro=3.18.4":              {Ecosystem: "Alpine:v3.18", Name: "openssl", Version: "3.1.4-r0"},
		"pkg:rpm/almalinux/openssl@3.0.7-1.el9?distro=almalinux-9.3": {Ecosystem: "AlmaLinux:9", Name: "openssl", Version: "3.0.7-1.el9"},
		"pkg:rpm/rocky/openssl@3.0.7-1.el9?distro=rocky-9":           {Ecosystem: "Rocky Linux:9", Name: "openssl", Version: "3.0.7-1.el9"},
		// The Trivy DB's distributions: SUSE's keep the service pack.
		"pkg:rpm/redhat/openssl@3.0.7-1.el9?distro=rhel-9.2":             {Ecosystem: "Red Hat:9", Name: "openssl", Version: "3.0.7-1.el9"},
		"pkg:rpm/amzn/openssl@3.0.8-1.amzn2023?distro=amzn-2023":         {Ecosystem: "Amazon Linux:2023", Name: "openssl", Version: "3.0.8-1.amzn2023"},
		"pkg:rpm/amzn/openssl@1.0.2k-1.amzn2?distro=amzn-2":              {Ecosystem: "Amazon Linux:2", Name: "openssl", Version: "1.0.2k-1.amzn2"},
		"pkg:rpm/amzn/openssl@1.0.2k-16.159.amzn1?distro=amzn-2018.03":   {Ecosystem: "Amazon Linux:1", Name: "openssl", Version: "1.0.2k-16.159.amzn1"},
		"pkg:rpm/amzn/openssl@1.0.2k-16.159.amzn1?distro=amzn-1":         {Ecosystem: "Amazon Linux:1", Name: "openssl", Version: "1.0.2k-16.159.amzn1"},
		"pkg:rpm/suse/libopenssl3@3.1.4-150600.5.1?distro=sles-15.6":     {Ecosystem: "SUSE Linux Enterprise:15.6", Name: "libopenssl3", Version: "3.1.4-150600.5.1"},
		"pkg:rpm/opensuse/libopenssl3@3.1.4-1?distro=opensuse-leap-15.6": {Ecosystem: "openSUSE Leap:15.6", Name: "libopenssl3", Version: "3.1.4-1"},
		// The epoch qualifier becomes part of the version, as OSV writes RPM versions.
		"pkg:rpm/almalinux/openssl@3.0.7-27.el9?distro=almalinux-9&epoch=1": {Ecosystem: "AlmaLinux:9", Name: "openssl", Version: "1:3.0.7-27.el9"},
		"pkg:rpm/almalinux/bash@5.1.8-9.el9?distro=almalinux-9&epoch=0":     {Ecosystem: "AlmaLinux:9", Name: "bash", Version: "5.1.8-9.el9"},
		// The upstream qualifier names the source package, which Debian, Ubuntu and Alpine advisories key on; rpm
		// also takes a source RPM file name, as other tools write it.
		"pkg:deb/debian/libssl3@3.0.11-1?distro=debian-12&upstream=openssl":                                  {Ecosystem: "Debian:12", Name: "libssl3", Source: "openssl", Version: "3.0.11-1"},
		"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12&upstream=openssl":                                  {Ecosystem: "Debian:12", Name: "openssl", Version: "3.0.11-1"},
		"pkg:deb/debian/gcc@4:12.2.0-3?distro=debian-12&upstream=gcc-defaults%401.203":                       {Ecosystem: "Debian:12", Name: "gcc", Source: "gcc-defaults", SourceVersion: "1.203", Version: "4:12.2.0-3"},
		"pkg:deb/debian/openssl@3.0.11-1%2Bb1?distro=debian-12&upstream=openssl%403.0.11-1":                  {Ecosystem: "Debian:12", Name: "openssl", Source: "openssl", SourceVersion: "3.0.11-1", Version: "3.0.11-1+b1"},
		"pkg:apk/alpine/libcrypto3@3.1.4-r0?distro=alpine-3.18&upstream=openssl":                             {Ecosystem: "Alpine:v3.18", Name: "libcrypto3", Source: "openssl", Version: "3.1.4-r0"},
		"pkg:rpm/rocky-linux/openssl-libs@3.0.7-1.el9?distro=rocky-linux-9&upstream=openssl":                 {Ecosystem: "Rocky Linux:9", Name: "openssl-libs", Source: "openssl", Version: "3.0.7-1.el9"},
		"pkg:rpm/almalinux/openssl-libs@3.0.7-1.el9?distro=almalinux-9&upstream=openssl-3.0.7-1.el9.src.rpm": {Ecosystem: "AlmaLinux:9", Name: "openssl-libs", Source: "openssl", Version: "3.0.7-1.el9"},
		// Package URLs lower-case golang namespaces; names are compared in lower case.
		"pkg:golang/github.com/BurntSushi/toml@v1.3.2": {Ecosystem: "Go", Name: "github.com/burntsushi/toml", Version: "v1.3.2"},
	}
	for in, want := range ok {
		got, err := ParsePURL(in)
		if err != nil {
			t.Errorf("ParsePURL(%q): %v", in, err)
			continue
		}
		got.PURL = ""
		if got != want {
			t.Errorf("ParsePURL(%q) = %+v, want %+v", in, got, want)
		}
	}
	for _, bad := range []string{"", "lodash@1", "pkg:npm/lodash", "pkg:deb/debian/openssl@1.0", "pkg:deb/fedora/x@1?distro=1",
		"pkg:apk/alpine/x@1?distro=edge", "pkg:rpm/fedora/x@1?distro=fedora-40", "pkg:generic/thing@1.0", "pkg:rpm/rocky/x@1"} {
		if _, err := ParsePURL(bad); err == nil {
			t.Errorf("ParsePURL(%q) accepted", bad)
		}
	}
	if _, err := ParsePURL("pkg:generic/x@1"); !errors.Is(err, ErrUnsupported) {
		t.Errorf("generic: %v, want ErrUnsupported", err)
	}
}

// TestMatchNames checks which package names a distribution package's advisories are looked up by: the source
// package for Debian, Ubuntu and Alpine (whose advisories name source packages), and both the binary and the
// source package for RPM distributions (Rocky Linux names either, AlmaLinux binary packages).
func TestMatchNames(t *testing.T) {
	for in, want := range map[string][]string{
		"pkg:deb/debian/libssl3@3.0.11-1?distro=debian-12&upstream=openssl":                  {"openssl"},
		"pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1?distro=ubuntu-22.04&upstream=openssl":         {"openssl"},
		"pkg:deb/debian/openssl@3.0.11-1?distro=debian-12":                                   {"openssl"},
		"pkg:apk/alpine/libcrypto3@3.1.4-r0?distro=alpine-3.18&upstream=openssl":             {"openssl"},
		"pkg:apk/alpine/busybox@1.36.1-r0?distro=alpine-3.18":                                {"busybox"},
		"pkg:rpm/rocky-linux/openssl-libs@3.0.7-1.el9?distro=rocky-linux-9&upstream=openssl": {"openssl-libs", "openssl"},
		"pkg:rpm/almalinux/openssl-libs@3.0.7-1.el9?distro=almalinux-9&upstream=openssl":     {"openssl-libs", "openssl"},
		"pkg:rpm/almalinux/openssl@3.0.7-1.el9?distro=almalinux-9":                           {"openssl"},
		"pkg:npm/lodash@4.17.20?upstream=other":                                              {"lodash"},
	} {
		p, err := ParsePURL(in)
		if err != nil {
			t.Fatal(err)
		}
		if got := p.matchNames(); !slices.Equal(got, want) {
			t.Errorf("%s: matchNames = %v, want %v", in, got, want)
		}
	}
}

func TestComparers(t *testing.T) {
	less := map[string][][2]string{
		"npm":           {{"4.17.20", "4.17.21"}, {"1.0.0-beta.1", "1.0.0"}},
		"PyPI":          {{"1.0rc1", "1.0"}, {"1.0", "1.0.post1"}, {"2.9", "2.10"}},
		"Maven":         {{"1.0-SNAPSHOT", "1.0"}, {"2.14.1", "2.15.0"}, {"1.0-alpha", "1.0-beta"}},
		"RubyGems":      {{"1.0.0.pre", "1.0.0"}, {"1.9", "1.10"}},
		"Go":            {{"v1.2.3", "1.2.4"}, {"1.2.3", "v1.10.0"}},
		"crates.io":     {{"0.9.0", "0.10.0"}},
		"NuGet":         {{"1.0.0", "1.0.1"}, {"9.0", "10.0"}},
		"Debian:12":     {{"2.0-1", "1:1.0-1"}, {"1.0~rc1", "1.0"}},
		"Ubuntu:22.04":  {{"3.0.2-0ubuntu1", "3.0.2-0ubuntu1.1"}},
		"Alpine:v3.18":  {{"3.1.4-r0", "3.1.4-r1"}, {"1.2_rc1", "1.2"}},
		"AlmaLinux:9":   {{"1.0-1.el9", "1.0-2.el9"}, {"1.0-1", "1:0.1-1"}},
		"Rocky Linux:9": {{"3.0.7-1.el9", "3.0.7-16.el9"}},
		// Composer patch releases sort after the release they patch.
		"Packagist": {{"2.4.3", "2.4.3-p1"}, {"2.4.3-p1", "2.4.3-p2"}, {"2.4.3-p2", "2.4.4"}, {"2.4.3-patch1", "2.4.4"}},
	}
	for eco, pairs := range less {
		cmp := comparerFor(eco)
		for _, p := range pairs {
			if c, ok := cmp(p[0], p[1]); !ok || c >= 0 {
				t.Errorf("%s: %s < %s: got %d %v", eco, p[0], p[1], c, ok)
			}
			if c, ok := cmp(p[1], p[0]); !ok || c <= 0 {
				t.Errorf("%s: %s > %s: got %d %v", eco, p[1], p[0], c, ok)
			}
		}
	}
	if _, ok := comparerFor("npm")("not a version", "1.0.0"); ok {
		t.Error("invalid npm version compared")
	}
}

func ev(kv ...string) []RangeEvent {
	var out []RangeEvent
	for i := 0; i+1 < len(kv); i += 2 {
		switch kv[i] {
		case "i":
			out = append(out, RangeEvent{Introduced: kv[i+1]})
		case "f":
			out = append(out, RangeEvent{Fixed: kv[i+1]})
		case "l":
			out = append(out, RangeEvent{LastAffected: kv[i+1]})
		}
	}
	return out
}

func TestAffectedMatch(t *testing.T) {
	a := Affected{Ecosystem: "npm", Name: "x", Ranges: []Range{
		{Type: "SEMVER", Events: ev("i", "0", "f", "1.2.0", "i", "2.0.0", "f", "2.3.1")},
		{Type: "GIT", Events: ev("i", "abc", "f", "def")},
	}}
	cases := map[string][]string{"0.1.0": {"1.2.0"}, "1.1.9": {"1.2.0"}, "2.0.0": {"2.3.1"}, "2.3.0": {"2.3.1"}}
	for v, fixed := range cases {
		ok, got := a.Match(v)
		if !ok || !slices.Equal(got, fixed) {
			t.Errorf("Match(%s) = %v %v, want affected, fixed %v", v, ok, got, fixed)
		}
	}
	for _, v := range []string{"1.2.0", "1.9.9", "2.3.1", "3.0.0"} {
		if ok, _ := a.Match(v); ok {
			t.Errorf("Match(%s) affected", v)
		}
	}
	// A version that cannot be placed in a range fails closed: affected, with no fix to suggest.
	if ok, fixed := a.Match("garbage"); !ok || len(fixed) != 0 {
		t.Errorf("Match(garbage) = %v %v, want affected", ok, fixed)
	}
	if ok, _ := (&Affected{Ecosystem: "PyPI", Ranges: []Range{{Type: "ECOSYSTEM", Events: ev("i", "0", "f", "1.1")}}}).Match("1_0!x"); !ok {
		t.Error("unparseable PyPI version unaffected")
	}
	// last_affected without a fix; unsorted events; explicit versions.
	b := Affected{Ecosystem: "PyPI", Ranges: []Range{{Type: "ECOSYSTEM", Events: ev("l", "1.5", "i", "1.0")}},
		Versions: []string{"0.9.1"}}
	for v, want := range map[string]bool{"0.9": false, "0.9.1": true, "1.0": true, "1.5": true, "1.5.1": false, "1.0rc1": false} {
		if ok, fixed := b.Match(v); ok != want || len(fixed) != 0 {
			t.Errorf("PyPI Match(%s) = %v %v, want %v", v, ok, fixed, want)
		}
	}
	// Go ranges are written without the v prefix.
	g := Affected{Ecosystem: "Go", Ranges: []Range{{Type: "SEMVER", Events: ev("i", "0", "f", "1.4.2")}}}
	if ok, fixed := g.Match("v1.4.1"); !ok || !slices.Equal(fixed, []string{"1.4.2"}) {
		t.Errorf("Go: %v %v", ok, fixed)
	}
	if ok, _ := g.Match("v1.4.2"); ok {
		t.Error("Go fixed version affected")
	}
	// A fix we cannot parse makes the range unknowable: it is skipped rather than left open forever.
	u := Affected{Ecosystem: "npm", Ranges: []Range{{Type: "SEMVER", Events: ev("i", "0", "f", "not-a-version")}}}
	if ok, _ := u.Match("9.9.9"); ok {
		t.Error("range with an unparseable fix matched")
	}
	// Composer: 2.4.3 is affected when the fix is 2.4.3-p2; an OSV record's name matches whatever case it uses.
	m := Affected{Ecosystem: "Packagist", Ranges: []Range{{Type: "ECOSYSTEM", Events: ev("i", "0", "f", "2.4.3-p2")}}}
	for v, want := range map[string]bool{"2.4.3": true, "2.4.3-p1": true, "2.4.3-p2": false, "2.4.4": false} {
		if ok, _ := m.Match(v); ok != want {
			t.Errorf("Packagist Match(%s) = %v, want %v", v, ok, want)
		}
	}
	if NormalizeName("Go", "github.com/BurntSushi/toml") != "github.com/burntsushi/toml" {
		t.Error("Go names are not compared in lower case")
	}
	if NormalizeName("SwiftURL", "github.com/ReactiveX/RxSwift") != "github.com/reactivex/rxswift" {
		t.Error("SwiftURL names are not compared in lower case")
	}
	// RPM with an epoch: a patched epoch-1 build is not affected by a fix written with its epoch.
	r := Affected{Ecosystem: "AlmaLinux:9", Ranges: []Range{{Type: "ECOSYSTEM", Events: ev("i", "0", "f", "1:3.0.7-24.el9")}}}
	pkg, _ := ParsePURL("pkg:rpm/almalinux/openssl@3.0.7-27.el9?distro=almalinux-9&epoch=1")
	if ok, _ := r.Match(pkg.Version); ok {
		t.Error("patched epoch-1 RPM matched")
	}
	pkg, _ = ParsePURL("pkg:rpm/almalinux/openssl@3.0.7-20.el9?distro=almalinux-9&epoch=1")
	if ok, _ := r.Match(pkg.Version); !ok {
		t.Error("vulnerable epoch-1 RPM not matched")
	}
}

func TestRecordSeverity(t *testing.T) {
	ghsa := json.RawMessage(`{"severity":"MODERATE","cwe_ids":[]}`)
	cases := []struct {
		sev   []osvSeverity
		db    json.RawMessage
		level string
	}{
		{nil, ghsa, Medium},
		{[]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}, nil, Critical},
		{[]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N"}}, nil, High},
		{[]osvSeverity{{Type: "CVSS_V4", Score: "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:L/VI:N/VA:N/SC:N/SI:N/SA:N"}}, nil, Medium},
		{[]osvSeverity{{Type: "Ubuntu", Score: "low"}}, nil, Low},
		{[]osvSeverity{{Type: "CVSS_V3", Score: "garbage"}}, nil, Unknown},
		{nil, json.RawMessage(`{"severity":["x"]}`), Unknown},
		{nil, nil, Unknown},
	}
	for i, c := range cases {
		if got, _ := recordSeverity(c.sev, c.db); got != c.level {
			t.Errorf("case %d: %s, want %s", i, got, c.level)
		}
	}
	if _, score := recordSeverity([]osvSeverity{{Type: "CVSS_V3", Score: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"}}, ghsa); score != 10 {
		t.Errorf("score = %v, want 10 (named severity still keeps the score)", score)
	}
}

func cand(id string, aliases []string, sev string, score float64, aff Affected) candidate {
	return candidate{adv: Advisory{ID: id, Aliases: aliases, Severity: sev, Score: score, Summary: id + " summary",
		Refs: []string{"https://example.org/" + id}}, aff: aff}
}

func TestMatchMergesAliases(t *testing.T) {
	aff := Affected{Ecosystem: "npm", Ranges: []Range{{Type: "SEMVER", Events: ev("i", "0", "f", "4.17.21")}}}
	aff2 := Affected{Ecosystem: "npm", Ranges: []Range{{Type: "SEMVER", Events: ev("i", "0", "f", "4.17.12")}}}
	none := Affected{Ecosystem: "npm", Ranges: []Range{{Type: "SEMVER", Events: ev("i", "5.0.0")}}}
	cands := []candidate{
		cand("GHSA-aaaa", []string{"CVE-2021-0001"}, High, 7.2, aff),
		cand("OSV-1", []string{"GHSA-aaaa"}, Critical, 9.1, aff),
		cand("GHSA-bbbb", nil, Low, 3, aff2),
		cand("GHSA-cccc", nil, Critical, 9, none),
	}
	fs := match(cands, "4.17.0")
	if len(fs) != 2 {
		t.Fatalf("findings = %+v", fs)
	}
	f := fs[0]
	if f.ID != "CVE-2021-0001" || !slices.Equal(f.Aliases, []string{"GHSA-aaaa", "OSV-1"}) || f.Severity != Critical ||
		f.Score != 9.1 || !slices.Equal(f.Fixed, []string{"4.17.21"}) || len(f.Refs) != 2 || f.Summary != "OSV-1 summary" {
		t.Errorf("merged = %+v", f)
	}
	if !f.HasID("ghsa-AAAA") || f.HasID("GHSA-bbbb") {
		t.Error("HasID")
	}
	if fs[1].ID != "GHSA-bbbb" || maxSeverity(fs) != Critical || maxSeverity(nil) != "" {
		t.Errorf("second = %+v", fs[1])
	}
	if got := match(cands, "4.17.21"); len(got) != 0 {
		t.Errorf("fixed version: %+v", got)
	}
}

func dur(d time.Duration) *repo.Duration { v := repo.Duration(d); return &v }
func boolp(b bool) *bool                 { return &b }

func TestEffectivePolicy(t *testing.T) {
	global := DefaultPolicy()
	if p := Effective(global, &repo.Repository{Kind: repo.Remote}); p.Mode != repo.VulnBlock || !p.FixedOnly ||
		!slices.Equal(p.Severities, []string{Critical, High}) {
		t.Errorf("remote default = %+v", p)
	}
	if p := Effective(global, &repo.Repository{Kind: repo.Local}); p.FixedOnly {
		t.Errorf("local default counts all: %+v", p)
	}
	global.FixedOnly = boolp(false)
	global.Licenses = &repo.LicensePolicy{Deny: []string{"AGPL-3.0-only"}}
	global.MinAge = dur(time.Hour)
	rp := &repo.Repository{Kind: repo.Remote, Vulnerabilities: &repo.VulnPolicy{Mode: repo.VulnReportOnly,
		Severities: []string{Critical}, MinAge: dur(48 * time.Hour)}}
	p := Effective(global, rp)
	if p.Mode != repo.VulnReportOnly || p.FixedOnly || !slices.Equal(p.Severities, []string{Critical}) ||
		p.MinAge != 48*time.Hour || !slices.Equal(p.Deny, []string{"AGPL-3.0-only"}) {
		t.Errorf("override = %+v", p)
	}
	if p := Effective(repo.VulnPolicy{}, &repo.Repository{Kind: repo.Local}); p.Mode != repo.VulnBlock || len(p.Severities) != 2 {
		t.Errorf("empty global = %+v", p)
	}
}

// A blocked download's message links the portal's artifact page and a pre-filled exception request.
func TestVerdictLinks(t *testing.T) {
	g := NewGate(nil, nil, Options{PublicURL: "https://registry.example.org"})
	rp := &repo.Repository{Name: "npm-remote", Kind: repo.Remote}
	d := &Decision{Repository: rp.Name, Mode: repo.VulnBlock, Failed: true, Blocked: true,
		Package:  &Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"},
		Findings: []Evaluated{{Finding: Finding{ID: "CVE-1", Severity: High}, Counted: true}}}
	r := httptest.NewRequest(http.MethodHead, "/npm/npm-remote/lodash/-/lodash-4.17.20.tgz", nil)
	msg, blocked := g.Verdict(r, rp, "lodash/-/lodash-4.17.20.tgz", "sha256:abc", d)
	if !blocked {
		t.Fatal("not blocked")
	}
	for _, want := range []string{
		"Details: https://registry.example.org/ui/repositories/npm-remote/artifact?path=lodash%2F-%2Flodash-4.17.20.tgz.",
		"https://registry.example.org/ui/security/requests?",
	} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "/api/v1/") {
		t.Errorf("message links the JSON API: %q", msg)
	}
}

func TestEvaluate(t *testing.T) {
	now := time.Date(2026, 12, 1, 0, 0, 0, 0, time.UTC)
	pkg := &Package{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", PURL: "pkg:npm/lodash@4.17.20"}
	findings := []Finding{
		{ID: "CVE-1", Aliases: []string{"GHSA-1"}, Severity: High, Fixed: []string{"4.17.21"}},
		{ID: "CVE-2", Severity: Critical},
		{ID: "CVE-3", Severity: Medium, Fixed: []string{"5.0.0"}},
	}
	pol := Policy{Mode: repo.VulnBlock, Severities: []string{Critical, High}}
	s := Subject{Repository: "npm-remote", Path: "lodash/-/lodash-4.17.20.tgz", Package: pkg}

	d := evaluate(pol, s, findings, nil, now)
	if !d.Blocked || !d.Findings[0].Counted || !d.Findings[1].Counted || d.Findings[2].Counted {
		t.Fatalf("decision = %+v", d)
	}
	msg := d.Message("https://registry.example.org/x", "https://registry.example.org/ui/security/requests?r")
	for _, want := range []string{"lodash@4.17.20 is blocked", "npm-remote", "CVE-1 (high, fixed in 4.17.21)",
		"CVE-2 (critical, no fixed version yet)", "Details: https://registry.example.org/x",
		"request an exception: https://registry.example.org/ui/security/requests?r", "scan-exception"} {
		if !strings.Contains(msg, want) {
			t.Errorf("message %q lacks %q", msg, want)
		}
	}
	if strings.Contains(msg, "CVE-3") {
		t.Errorf("message lists an uncounted finding: %q", msg)
	}
	if q := d.RequestQuery("sha256:abc").Encode(); q != "advisories=CVE-1%2C+CVE-2&package=pkg%3Anpm%2Flodash&repository=npm-remote&versions=4.17.20" {
		t.Errorf("request query = %s", q)
	}

	// Fixed-only ignores CVE-2; an exception (by alias) accepts CVE-1.
	pol.FixedOnly = true
	exc := &Exception{ID: 7, Repository: "npm-remote", Ecosystem: "npm", Name: "lodash", Versions: "<4.17.21",
		Advisories: []string{"GHSA-1"}, ExpiresAt: now.Add(time.Hour)}
	d = evaluate(pol, s, findings, []*Exception{exc}, now)
	if d.Failed || d.Findings[0].Exception != 7 || d.Findings[1].Counted || statusOf(d) != StatusExcepted {
		t.Errorf("fixed-only with exception = %+v", d)
	}
	// Expired, wrong repository, or wrong version range: no effect.
	for _, e := range []*Exception{
		{ID: 1, Repository: "npm-remote", Ecosystem: "npm", Name: "lodash", Advisories: []string{"*"}, ExpiresAt: now},
		{ID: 2, Repository: "other", Ecosystem: "npm", Name: "lodash", Advisories: []string{"*"}, ExpiresAt: now.Add(time.Hour)},
		{ID: 3, Repository: "*", Ecosystem: "npm", Name: "lodash", Versions: ">=4.17.21", Advisories: []string{"*"}, ExpiresAt: now.Add(time.Hour)},
		{ID: 4, Repository: "*", Ecosystem: "npm", Name: "underscore", Advisories: []string{"*"}, ExpiresAt: now.Add(time.Hour)},
		{ID: 5, Repository: "*", Digest: "sha256:other", Advisories: []string{"*"}, ExpiresAt: now.Add(time.Hour)},
	} {
		if d := evaluate(pol, s, findings, []*Exception{e}, now); !d.Failed {
			t.Errorf("exception %d applied", e.ID)
		}
	}
	// Report-only fails but does not block.
	pol.Mode = repo.VulnReportOnly
	if d := evaluate(pol, s, findings, nil, now); !d.Failed || d.Blocked {
		t.Errorf("report-only = %+v", d)
	}

	// License and minimum-age rules.
	pol = Policy{Mode: repo.VulnBlock, Severities: []string{Critical}, Deny: []string{"agpl-3.0-only"}, MinAge: 72 * time.Hour}
	pub := now.Add(-time.Hour)
	s2 := Subject{Repository: "r", Path: "p", Licenses: []string{"AGPL-3.0-only"}, PublishedAt: &pub}
	d = evaluate(pol, s2, nil, nil, now)
	if !d.Blocked || len(d.Violations) != 2 || d.Violations[0].Rule != RuleLicense || d.Violations[1].Rule != RuleMinAge {
		t.Fatalf("rules = %+v", d)
	}
	if msg := d.Message("", ""); !strings.Contains(msg, "p is blocked") || !strings.Contains(msg, "AGPL-3.0-only is denied") ||
		!strings.Contains(msg, "minimum age is 72h0m0s") || strings.Contains(msg, "Details") ||
		!strings.Contains(msg, "in the portal (Security, Exception requests)") {
		t.Errorf("rules message = %q", msg)
	}
	if q := d.RequestQuery("sha256:abc").Encode(); q != "digest=sha256%3Aabc&repository=r&rules=license%2C+min-age" {
		t.Errorf("rules request query = %s", q)
	}
	waive := &Exception{ID: 9, Repository: "r", Digest: "sha256:abc", Rules: []string{RuleLicense, RuleMinAge}, ExpiresAt: now.Add(time.Hour)}
	s2.Digest = "sha256:abc"
	if d := evaluate(pol, s2, nil, []*Exception{waive}, now); d.Failed || d.Violations[0].Exception != 9 {
		t.Errorf("waived = %+v", d)
	}
	pol.Deny, pol.Allow = nil, []string{"MIT", "Apache-2.0"}
	if d := evaluate(pol, Subject{Licenses: []string{"GPL-2.0-only"}}, nil, nil, now); len(d.Violations) != 1 {
		t.Errorf("allow list = %+v", d)
	}
	if d := evaluate(pol, Subject{Licenses: []string{"mit"}}, nil, nil, now); d.Failed {
		t.Errorf("allowed license = %+v", d)
	}
	if d := evaluate(pol, Subject{}, nil, nil, now); d.Failed {
		t.Errorf("unknown license and age must pass: %+v", d)
	}
}

func TestExceptionValidateAndConstraints(t *testing.T) {
	now := time.Now()
	good := Exception{Repository: "npm-remote", Package: "pkg:npm/lodash", Versions: ">=4.0.0, <4.17.21",
		Advisories: []string{"CVE-2021-23337"}, Reason: "not reachable", ExpiresAt: now.Add(24 * time.Hour)}
	if err := good.validate(now, 30*24*time.Hour); err != nil || good.Ecosystem != "npm" || good.Name != "lodash" {
		t.Fatalf("valid exception: %v %+v", err, good)
	}
	if packageRef("npm", "@babel/core") != "pkg:npm/%40babel/core" || packageRef("Maven", "g:a") != "pkg:maven/g/a" ||
		packageRef("Debian:12", "x") != "Debian:12/x" || packageRef("", "x") != "/x" {
		t.Errorf("packageRef: %s %s", packageRef("npm", "@babel/core"), packageRef("Maven", "g:a"))
	}
	bad := []func(e *Exception){
		func(e *Exception) { e.Repository = "" },
		func(e *Exception) { e.Package = "" },
		func(e *Exception) { e.Package = "pkg:generic/x" },
		func(e *Exception) { e.Versions = ">=not a version" },
		func(e *Exception) { e.Versions = ">=" },
		func(e *Exception) { e.Advisories = nil },
		func(e *Exception) { e.Rules = []string{"everything"} },
		func(e *Exception) { e.Reason = "  " },
		func(e *Exception) { e.ExpiresAt = now.Add(-time.Second) },
		func(e *Exception) { e.ExpiresAt = now.Add(31 * 24 * time.Hour) },
		func(e *Exception) { e.Package, e.Digest = "", "md5:x" },
		func(e *Exception) { e.Package, e.Digest = "", "sha256:abc" }, // versions without package
	}
	for i, mod := range bad {
		e := good
		e.Advisories = slices.Clone(good.Advisories)
		mod(&e)
		if err := e.validate(now, 30*24*time.Hour); !errors.Is(err, ErrInvalid) {
			t.Errorf("case %d accepted: %v", i, err)
		}
	}
	cmp := comparerFor("npm")
	for expr, cases := range map[string]map[string]bool{
		"":                {"1.0.0": true},
		"1.2.3":           {"1.2.3": true, "1.2.4": false},
		"==1.2.3":         {"1.2.3": true},
		">1.0.0, <=2.0.0": {"1.0.0": false, "1.5.0": true, "2.0.0": true, "2.0.1": false},
		"!=1.5.0":         {"1.5.0": false, "1.5.1": true, "bogus": false},
	} {
		c, err := parseConstraint(expr, cmp)
		if err != nil {
			t.Fatalf("parseConstraint(%q): %v", expr, err)
		}
		for v, want := range cases {
			if c(v) != want {
				t.Errorf("%q matches %s = %v", expr, v, !want)
			}
		}
	}
}

func TestExceptionAcceptsBundledFindings(t *testing.T) {
	low := Exception{Advisories: []string{"CVE-2024-0002"}}
	one := &Finding{ID: "CVE-2024-0002", Aliases: []string{"GHSA-aaaa-bbbb-cccc"}}
	if !low.acceptsFinding(one) || !(&Exception{Advisories: []string{"GHSA-aaaa-bbbb-cccc"}}).acceptsFinding(one) {
		t.Error("one issue: naming any of its ids should accept it")
	}
	// A finding bundling two CVEs is accepted only when both are named.
	bundle := &Finding{ID: "CVE-2024-0001", Aliases: []string{"CVE-2024-0002", "DSA-5000-1"}}
	if low.acceptsFinding(bundle) || (&Exception{Advisories: []string{"DSA-5000-1"}}).acceptsFinding(bundle) {
		t.Error("an exception for one CVE waived another merged with it")
	}
	if !(&Exception{Advisories: []string{"CVE-2024-0001", "CVE-2024-0002"}}).acceptsFinding(bundle) ||
		!(&Exception{Advisories: []string{"*"}}).acceptsFinding(bundle) {
		t.Error("naming every CVE (or *) should accept the bundle")
	}
}

func TestIsPrerelease(t *testing.T) {
	for _, c := range []struct {
		eco, v string
		want   bool
	}{
		{"npm", "1.2.3", false}, {"npm", "1.2.3-beta.1", true}, {"npm", "1.2.3+build.5", false},
		{"Go", "v0.0.0-20260101000000-abcdef123456", true}, {"Go", "v1.4.0", false},
		{"PyPI", "2.0", false}, {"PyPI", "2.0rc1", true}, {"PyPI", "2.0.dev3", true}, {"PyPI", "2.0a1", true},
		{"PyPI", "2.0.post1", false}, {"PyPI", "2.0+local.a1", false},
		{"Maven", "1.0-SNAPSHOT", true}, {"Maven", "1.0.0", false}, {"Maven", "2.0-rc1", true},
		{"Maven", "1.0-M2", true}, {"Maven", "5.3.20.RELEASE", false}, {"Maven", "1.0-beta", true},
		{"Maven", "31.1-jre", false},
		{"RubyGems", "7.1.0", false}, {"RubyGems", "7.1.0.rc2", true},
		{"Debian:12", "1.0~rc1-1", true}, {"Debian:12", "1.0-1", false},
		{"Alpine:v3.20", "1.0_rc1-r0", true}, {"Alpine:v3.20", "1.0-r0", false},
		{"NuGet", "6.0.0-preview.1", true}, {"Packagist", "2.0.0-RC1", true}, {"Packagist", "2.0.0", false},
		{"Packagist", "2.4.3-p1", false}, {"Packagist", "2.4.3-patch2", false}, {"Packagist", "2.0.0-beta2", true},
		{"Packagist", "dev-main", true}, {"Packagist", "1.0.x-dev", true},
		{"CRAN", "1.2-3", false}, {"ConanCenter", "1.2.3-1", false}, {"ConanCenter", "1.2.3-rc1", true},
		{"Maven", "1.0-20260101.120000-3", true},
	} {
		if got := IsPrerelease(c.eco, c.v); got != c.want {
			t.Errorf("IsPrerelease(%s, %s) = %v", c.eco, c.v, got)
		}
	}
	if c, ok := CompareVersions("Maven", "1.10", "1.9"); !ok || c <= 0 {
		t.Errorf("CompareVersions(Maven, 1.10, 1.9) = %d %v", c, ok)
	}
}

// A timestamped snapshot build sorts as its snapshot: before the release, after the previous release, and builds
// by build number. An advisory fixed in the release affects the release's snapshot builds.
func TestMavenSnapshotBuildOrder(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0-20260101.120000-3", "1.0", -1},
		{"1.0-20260101.120000-3", "0.9", 1},
		{"1.0-20260101.120000-3", "1.0-SNAPSHOT", 1},
		{"1.0-20260101.120000-3", "1.0-20260101.120000-12", -1},
		{"1.0-20260102.000000-1", "1.0-20260101.120000-12", 1},
		{"1.0-20260101.120000-3", "1.0-20260101.120000-3", 0},
		{"1.10", "1.9", 1},
	} {
		if got, ok := CompareVersions("Maven", tc.a, tc.b); !ok || got != tc.want {
			t.Errorf("CompareVersions(%s, %s) = %d, %v; want %d", tc.a, tc.b, got, ok, tc.want)
		}
	}
	events := []RangeEvent{{Introduced: "0"}, {Fixed: "1.0"}}
	if hit, _ := matchRange(comparerFor("Maven"), events, "1.0-20260101.120000-3"); !hit {
		t.Error("a 1.0 snapshot build is not affected by an advisory fixed in 1.0")
	}
	if hit, _ := matchRange(comparerFor("Maven"), events, "1.0"); hit {
		t.Error("1.0 is affected")
	}
}

// TestCondaVersionOrder checks conda's VersionOrder on the examples of conda's own documentation.
func TestCondaVersionOrder(t *testing.T) {
	ordered := []string{"0.4", "0.4.0", "0.4.1.rc", "0.4.1.RC", "0.4.1", "0.5a1", "0.5b3", "0.5C1", "0.5", "0.9.6",
		"0.960923", "1.0", "1.1dev1", "1.1_", "1.1a1", "1.1.0dev1", "1.1.a1", "1.1.0rc1", "1.1.0", "1.1.0post1",
		"1.1post1", "1996.07.12", "1!0.4.1", "1!3.1.1.6", "2!0.4.1"}
	for i := 1; i < len(ordered); i++ {
		a, b := ordered[i-1], ordered[i]
		c, ok := CompareVersions("conda", a, b)
		if !ok || (c > 0) {
			t.Errorf("CompareVersions(conda, %s, %s) = %d, %v; want <= 0", a, b, c, ok)
		}
	}
	for _, eq := range [][2]string{{"0.4", "0.4.0"}, {"0.4.1.rc", "0.4.1.RC"}, {"1.1.0dev1", "1.1.dev1"}, {"1.1.0", "1.1.0.0"}} {
		if c, ok := CompareVersions("conda", eq[0], eq[1]); !ok || c != 0 {
			t.Errorf("CompareVersions(conda, %s, %s) = %d, %v; want 0", eq[0], eq[1], c, ok)
		}
	}
	if _, ok := CompareVersions("conda", "1.0 beta", "1.0"); ok {
		t.Error("a version with a space parses")
	}
}

func TestCRANVersionOrder(t *testing.T) {
	for _, tc := range []struct {
		a, b string
		want int
	}{
		{"1.0-1", "1.0", 1}, {"0.9-12", "0.9.2", 1}, {"1.10", "1.9", 1}, {"1.0.0", "1.0-0", 0},
		{"1.0", "1.0.1", -1}, {"2.5-1", "2.5.1", 0}, {"0.3-0", "0.12", -1},
	} {
		if got, ok := CompareVersions("CRAN", tc.a, tc.b); !ok || got != tc.want {
			t.Errorf("CompareVersions(CRAN, %s, %s) = %d, %v; want %d", tc.a, tc.b, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"1.0a", "1..0", "+1.0", "1.0-"} {
		if _, ok := CompareVersions("CRAN", bad, "1.0"); ok {
			t.Errorf("CompareVersions(CRAN, %s) parsed", bad)
		}
	}
	if IsPrerelease("CRAN", "1.0-1") {
		t.Error("1.0-1 is a CRAN release")
	}
}

// TestUnplacedLog checks the warning for a distribution package the gate cannot check says what to do: set the
// repository's distribution only when its package URL names none.
func TestUnplacedLog(t *testing.T) {
	var buf strings.Builder
	g := &Gate{opts: Options{Logger: slog.New(slog.NewTextHandler(&buf, nil))}, now: time.Now}
	g.unplaced(&repo.Repository{Name: "nodist"}, &artifact.Artifact{Path: "a.deb", PURL: "pkg:deb/debian/a@1.0?arch=all"})
	g.unplaced(&repo.Repository{Name: "dist"}, &artifact.Artifact{Path: "b.deb", PURL: "pkg:deb/debian/b?arch=all&distro=debian-12"})
	g.unplaced(&repo.Repository{Name: "dist"}, &artifact.Artifact{Path: "c.deb", PURL: "pkg:deb/debian/c?arch=all&distro=debian-12"})
	lines := strings.Split(strings.TrimSpace(buf.String()), "\n")
	if len(lines) != 2 || !strings.Contains(lines[0], "set the distribution") || strings.Contains(lines[1], "set the distribution") ||
		!strings.Contains(lines[1], "no version") {
		t.Errorf("log:\n%s", buf.String())
	}
}
