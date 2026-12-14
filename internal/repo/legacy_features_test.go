// SPDX-License-Identifier: Apache-2.0

package repo

// The legacy* tables and functions are a frozen copy of the per-format rules this package held, before each format
// registered its own (RegisterFeatures, RegisterDistributions). The tests compare the registered rules with them,
// so moving them changed no behavior. Do not change them to make a test pass. The formats register at init time;
// formats_test.go links them all into this test binary.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"
	"testing"
)

var legacyDistroFamilies = map[string]struct {
	format  string
	release *regexp.Regexp
}{
	"debian":    {"apt", regexp.MustCompile(`^(\d{1,2}|buster|bullseye|bookworm|trixie|forky)$`)},
	"ubuntu":    {"apt", regexp.MustCompile(`^\d{2}\.\d{2}$`)},
	"alpine":    {"apk", regexp.MustCompile(`^v?\d+\.\d+$`)},
	"rocky":     {"rpm", regexp.MustCompile(`^\d{1,2}$`)},
	"almalinux": {"rpm", regexp.MustCompile(`^\d{1,2}$`)},
}

var legacyDistroFormats = map[string]string{
	"apt": "debian:<release> (12 or bookworm) or ubuntu:<release> (22.04)",
	"apk": "alpine:<release> (v3.18)",
	"rpm": "rocky:<major> (9) or almalinux:<major> (9)",
}

func legacyParseDistribution(format, s string) (d Distro, msg string) {
	if s == "" {
		return Distro{}, ""
	}
	want, ok := legacyDistroFormats[format]
	if !ok {
		return Distro{}, "distribution applies to apt, apk and rpm repositories only"
	}
	id, rel, _ := strings.Cut(s, ":")
	f, ok := legacyDistroFamilies[id]
	if !ok || f.format != format || !f.release.MatchString(rel) {
		return Distro{}, fmt.Sprintf("distribution %q must be %s", s, want)
	}
	return Distro{ID: id, Release: rel}, ""
}

func legacyNamespace(d Distro) string {
	if d.ID == "rocky" {
		return "rocky-linux"
	}
	return d.ID
}

// The only message the registration changed: the formats are named in sorted order.
var legacyMessageRenames = map[string]string{
	"distribution applies to apt, apk and rpm repositories only": "distribution applies to apk, apt and rpm repositories only",
}

// Changed after the move, on purpose: the rpm format registered the distributions the Trivy DB has advisories for
// (feat/trivy-db). Settings naming them are checked by TestParseDistribution; rpm's usage message names them.
var (
	addedDistributions = []string{"rhel", "amzn", "sles", "opensuse-leap"}
	addedUsageRenames  = map[string]string{"rocky:<major> (9) or almalinux:<major> (9)": "rocky:<major> (9), " +
		"almalinux:<major> (9), rhel:<major> (9), amzn:<release> (2023), sles:<release> (15.6) or opensuse-leap:<release> (15.6)"}
)

// legacyFormats are the 25 formats, and two that are not.
var legacyFormats = []string{"ansible", "apk", "apt", "cargo", "cocoapods", "composer", "conan", "conda", "cran",
	"docker", "generic", "gitlfs", "go", "helm", "huggingface", "maven", "npm", "nuget", "pub", "pypi", "rpm",
	"rubygems", "swift", "terraform", "vagrant", "", "no-such-format"}

// TestDistributionsUnchanged compares the distribution setting each format registers with the central tables it
// replaced: what it accepts for every format, the messages, and the package URL namespace and qualifier.
func TestDistributionsUnchanged(t *testing.T) {
	settings := []string{"", "debian:12", "debian:bookworm", "debian:forky", "debian:123", "debian", "debian:",
		"ubuntu:22.04", "ubuntu:jammy", "ubuntu:2204", "alpine:v3.18", "alpine:3.20", "alpine:edge", "alpine:v3",
		"rocky:9", "rocky:10", "rocky:9.3", "almalinux:8", "almalinux:", "rhel:9", "fedora:40", "Debian:12",
		"rocky-linux:9", ":12", "debian:12:x"}
	for _, f := range legacyFormats {
		for _, s := range settings {
			if id, _, _ := strings.Cut(s, ":"); f == "rpm" && slices.Contains(addedDistributions, id) {
				continue
			}
			wantD, wantMsg := legacyParseDistribution(f, s)
			if r, ok := legacyMessageRenames[wantMsg]; ok {
				wantMsg = r
			}
			for old, renamed := range addedUsageRenames {
				wantMsg = strings.Replace(wantMsg, old, renamed, 1)
			}
			gotD, gotMsg := parseDistribution(f, s)
			if gotD != wantD || gotMsg != wantMsg {
				t.Errorf("parseDistribution(%q, %q) = %+v %q, was %+v %q", f, s, gotD, gotMsg, wantD, wantMsg)
			}
		}
	}
	for _, id := range []string{"debian", "ubuntu", "alpine", "rocky", "almalinux", "", "fedora"} {
		for _, rel := range []string{"9", "v3.18", ""} {
			d := Distro{ID: id, Release: rel}
			if got, want := d.Namespace(), legacyNamespace(d); got != want {
				t.Errorf("namespace of %+v = %q, was %q", d, got, want)
			}
			want := ""
			if id != "" {
				want = legacyNamespace(d) + "-" + strings.TrimPrefix(rel, "v")
			}
			if got := d.Qualifier(); got != want {
				t.Errorf("qualifier of %+v = %q, was %q", d, got, want)
			}
		}
	}
}

// TestFeatureChecksUnchanged compares the format checks of local.versionPolicy, remote.cloudAuth,
// local.exportTargets and promotion with the format names they compared with before the formats registered them.
func TestFeatureChecksUnchanged(t *testing.T) {
	errText := func(err error) string {
		if err == nil {
			return ""
		}
		return err.Error()
	}
	for _, f := range legacyFormats {
		for _, vp := range []string{"", "releases", "snapshots", "both"} {
			want := ""
			switch vp {
			case "":
			case "releases", "snapshots":
				if f != "maven" {
					want = errText(invalid("local.versionPolicy applies to maven repositories only"))
				}
			default:
				want = errText(invalid("local.versionPolicy must be \"releases\", \"snapshots\" or empty"))
			}
			r := &Repository{Name: "x", Format: f, Kind: Local, Local: &LocalConfig{VersionPolicy: vp}}
			if got := errText(r.validate(nil)); got != want {
				t.Errorf("%s with versionPolicy %q: %q, was %q", f, vp, got, want)
			}
		}

		for _, typ := range []string{CloudECR, CloudACR, "gcr"} {
			want := ""
			switch {
			case f != "docker":
				want = errText(invalid("remote.cloudAuth applies to docker repositories only"))
			case typ != CloudECR && typ != CloudACR:
				want = errText(invalid("remote.cloudAuth.type must be %q or %q", CloudECR, CloudACR))
			}
			r := &Repository{Name: "x", Format: f, Kind: Remote, Remote: &RemoteConfig{URL: "https://registry.example.org",
				CloudAuth: &CloudAuth{Type: typ}}}
			if got := errText(r.validate(nil)); got != want {
				t.Errorf("%s with cloudAuth %q: %q, was %q", f, typ, got, want)
			}
		}

		r := &Repository{Name: "x", Format: f, Kind: Local, Local: &LocalConfig{ExportTargets: []ExportTarget{{Name: "Bad name"}}}}
		err := errText(r.validate(nil))
		if notGeneric := errText(invalid("local.exportTargets apply to generic repositories only")); f != "generic" {
			if err != notGeneric {
				t.Errorf("%s with export targets: %q, was %q", f, err, notGeneric)
			}
		} else if err == "" || err == notGeneric {
			// A generic repository's targets are checked further: this one's name is invalid.
			t.Errorf("generic with an invalid export target: %q", err)
		}

		if got, want := HasFeature(f, FeaturePromotion), f == "generic"; got != want {
			t.Errorf("%s promotable = %v, was %v", f, got, want)
		}
		if got, want := HasFeature(f, FeatureExportTargets), f == "generic"; got != want {
			t.Errorf("%s has export targets = %v, was %v", f, got, want)
		}
	}
	// The messages of the API's promotion and export target checks name the same formats as before.
	if got := strings.Join(FormatsWith(FeaturePromotion), ", "); got != "generic" {
		t.Errorf("promotion supports %q, was %q", got, "generic")
	}
	if got := FormatsWithText(FeatureExportTargets); got != "generic" {
		t.Errorf("export targets apply to %q, was %q", got, "generic")
	}
}

func TestFormatList(t *testing.T) {
	for want, in := range map[string][]string{"no": nil, "a": {"a"}, "a and b": {"a", "b"}, "a, b and c": {"a", "b", "c"}} {
		if got := formatList(in); got != want {
			t.Errorf("formatList(%q) = %q, want %q", in, got, want)
		}
	}
}
