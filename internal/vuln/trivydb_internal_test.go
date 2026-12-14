// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"encoding/json"
	"io"
	"strings"
	"testing"
)

// TestTrivySeverity is the severity rule for distribution packages (docs/vulnerabilities.md#severity): the vendor's
// rating, from the package's advisory or the vulnerability's; else the highest of the others, NVD's among equals.
func TestTrivySeverity(t *testing.T) {
	v := &trivyVuln{VendorSeverity: map[string]int{"nvd": 4, "redhat": 2, "ghsa": 3}}
	for _, c := range []struct {
		name, vendor   string
		own            int
		v              *trivyVuln
		level, source  string
		vendorSeverity bool
	}{
		{"the advisory's own rating", "amazon", 3, v, High, "amazon", true},
		{"the vendor's rating of the vulnerability", "redhat", 0, v, Medium, "redhat", true},
		{"no vendor rating: the highest", "rocky", 0, v, Critical, "nvd", false},
		{"NVD first among equals", "rocky", 0, &trivyVuln{VendorSeverity: map[string]int{"alpine": 3, "nvd": 3, "ghsa": 3}}, High, "nvd", false},
		{"the highest without NVD", "rocky", 0, &trivyVuln{VendorSeverity: map[string]int{"ghsa": 2, "osv": 3}}, High, "osv", false},
		{"no rating", "rocky", 0, &trivyVuln{}, Unknown, "", false},
		{"no details", "rocky", 0, nil, Unknown, "", false},
	} {
		level, source, isVendor := trivySeverity(c.vendor, c.own, c.v)
		if level != c.level || source != c.source || isVendor != c.vendorSeverity {
			t.Errorf("%s: %s %q %v, want %s %q %v", c.name, level, source, isVendor, c.level, c.source, c.vendorSeverity)
		}
	}
}

// TestMatchPrefersVendorSeverity merges a distribution vendor's rating with higher ratings of the same
// vulnerability from other sources: the vendor's wins, and the finding says whose it is.
func TestMatchPrefersVendorSeverity(t *testing.T) {
	rng := []Range{{Type: "ECOSYSTEM", Events: []RangeEvent{{Introduced: "0"}, {Fixed: "2.0"}}}}
	cand := func(source, id, sev string, aff Affected) candidate {
		aff.Ecosystem, aff.Name, aff.Ranges = "Red Hat:9", "openssl", rng
		return candidate{adv: Advisory{Source: source, ID: id, Severity: sev}, aff: aff}
	}
	nvd := cand(SourceTrivy, "CVE-2026-1", Critical, Affected{Severity: Critical, SeveritySource: "nvd"})
	vendor := cand(SourceTrivy, "CVE-2026-1", Critical, Affected{Severity: Low, SeveritySource: "redhat", VendorSeverity: true,
		Attribution: &Attribution{Source: SourceTrivy, Name: "Red Hat OVAL v2", URL: "https://access.redhat.com/security/cve/CVE-2026-1"}})
	fs := match([]candidate{nvd, vendor}, "1.0")
	if len(fs) != 1 || fs[0].Severity != Low || fs[0].SeveritySource != "redhat" || len(fs[0].Sources) != 2 {
		t.Fatalf("vendor and NVD = %+v", fs)
	}
	// Without a vendor rating, the highest.
	other := cand(SourceTrivy, "CVE-2026-1", Medium, Affected{Severity: Medium, SeveritySource: "ghsa"})
	if fs := match([]candidate{other, nvd}, "1.0"); fs[0].Severity != Critical || fs[0].SeveritySource != "nvd" {
		t.Errorf("no vendor = %+v", fs)
	}
	// A vendor entry without a rating does not count as one.
	unrated := cand(SourceTrivy, "CVE-2026-1", Unknown, Affected{Severity: Unknown, VendorSeverity: true})
	if fs := match([]candidate{unrated, nvd}, "1.0"); fs[0].Severity != Critical {
		t.Errorf("unrated vendor = %+v", fs)
	}
	// OSV's advisories in a distribution's ecosystem are the distribution's own; in a language ecosystem, not.
	rlsa := candidate{adv: Advisory{Source: SourceOSV, ID: "RLSA-2026:1", Aliases: []string{"CVE-2026-1"}, Severity: Low},
		aff: Affected{Ecosystem: "Rocky Linux:9", Name: "openssl", Ranges: rng}}
	if fs := match([]candidate{nvd, rlsa}, "1.0"); fs[0].Severity != Low || fs[0].SeveritySource != SourceOSV {
		t.Errorf("OSV vendor = %+v", fs)
	}
	ghsa := candidate{adv: Advisory{Source: SourceOSV, ID: "GHSA-aaaa-bbbb-cccc", Aliases: []string{"CVE-2026-1"}, Severity: Low},
		aff: Affected{Ecosystem: "npm", Name: "openssl", Ranges: rng}}
	if fs := match([]candidate{nvd, ghsa}, "1.0"); fs[0].Severity != Critical {
		t.Errorf("language advisory = %+v", fs)
	}
}

// TestTrivyDBArtifactNotScanned: a repository mirroring the Trivy DB serves it whatever its policy, so the gate
// never blocks the advisory source it needs; but only the DB is exempt, never a runnable image, whatever its
// manifest's artifactType says.
func TestTrivyDBArtifactNotScanned(t *testing.T) {
	manifest := func(artifactType string, layers ...string) []byte {
		var ls []map[string]string
		for _, l := range layers {
			ls = append(ls, map[string]string{"mediaType": l, "digest": "sha256:" + strings.Repeat("0", 64)})
		}
		b, err := json.Marshal(map[string]any{"schemaVersion": 2, "artifactType": artifactType, "layers": ls})
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	const imageConfig = "application/vnd.oci.image.config.v1+json"
	const tarLayer = "application/vnd.oci.image.layer.v1.tar+gzip"
	for _, tc := range []struct {
		name    string
		img     *Image
		scanned bool
	}{
		{"the Trivy DB (empty config)", &Image{ConfigMediaType: "application/vnd.oci.empty.v1+json",
			Manifest: manifest(TrivyDBArtifactType, TrivyDBLayerType)}, false},
		{"the Trivy DB (Trivy config)", &Image{ConfigMediaType: TrivyDBArtifactType,
			Manifest: manifest("", TrivyDBLayerType)}, false},
		{"an image claiming the Trivy DB's artifactType", &Image{ConfigMediaType: imageConfig,
			Manifest: manifest(TrivyDBArtifactType, TrivyDBLayerType)}, true},
		{"a Trivy config with an image layer", &Image{ConfigMediaType: TrivyDBArtifactType,
			Manifest: manifest(TrivyDBArtifactType, TrivyDBLayerType, tarLayer)}, true},
		{"a Trivy config without layers", &Image{ConfigMediaType: TrivyDBArtifactType, Manifest: manifest("")}, true},
		{"a Trivy config with an unreadable manifest", &Image{ConfigMediaType: TrivyDBArtifactType,
			Manifest: []byte("{")}, true},
		{"an image", &Image{ConfigMediaType: imageConfig, Manifest: manifest("", tarLayer)}, true},
	} {
		img := tc.img
		img.MediaType = imageMediaTypes[0]
		img.Open = func(context.Context, string) (io.ReadCloser, error) { return nil, io.EOF }
		scanned := false
		scanner, _, _ := imageRun(scannerFunc(func() { scanned = true }), func(context.Context) (*Image, error) { return img, nil })(context.Background())
		if scanned != tc.scanned || (scanner == "none") == tc.scanned {
			t.Errorf("%s: scanned %v (scanner %q), want %v", tc.name, scanned, scanner, tc.scanned)
		}
	}
}

type scannerFunc func()

func (scannerFunc) Name() string { return "test" }
func (f scannerFunc) Scan(context.Context, *Image) ([]Finding, error) {
	f()
	return nil, nil
}
