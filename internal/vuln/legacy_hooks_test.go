// SPDX-License-Identifier: Apache-2.0

package vuln

// The legacy* functions below are a frozen copy of the per-format rules the gate held centrally (package name
// normalization, which names advisories are looked up by, RPM's epoch and source RPM names, and the content-scanned
// archive suffixes), before each format registered its own. The tests compare the registered rules with them, so
// moving them changed no behavior. Do not change them to make a test pass. The formats register at init time;
// formats_test.go links them all into this test binary.

import (
	"maps"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"
)

var legacyPypiSep = regexp.MustCompile(`[-_.]+`)

func legacyNormalizeName(ecosystem, name string) string {
	switch baseEcosystem(ecosystem) {
	case "PyPI":
		return legacyPypiSep.ReplaceAllString(strings.ToLower(name), "-")
	case "NuGet", "Packagist", "ConanCenter", "Go", "SwiftURL":
		return strings.ToLower(name)
	}
	return name
}

func legacyMatchNames(p Package) []string {
	switch baseEcosystem(p.Ecosystem) {
	case "Debian", "Ubuntu", "Alpine":
		if p.Source != "" {
			return []string{p.Source}
		}
	case "AlmaLinux", "Rocky Linux", "Red Hat":
		if p.Source != "" && p.Source != p.Name {
			return []string{p.Name, p.Source}
		}
	}
	return []string{p.Name}
}

func legacyVersion(p packageurl.PackageURL) string {
	if epoch := p.Qualifiers.Map()["epoch"]; p.Type == "rpm" && epoch != "" && epoch != "0" && !strings.Contains(p.Version, ":") {
		return epoch + ":" + p.Version
	}
	return p.Version
}

func legacySourceName(typ, upstream string) string {
	if typ == "rpm" {
		for _, ext := range []string{".src.rpm", ".nosrc.rpm"} {
			if base, ok := strings.CutSuffix(upstream, ext); ok {
				if i := strings.LastIndex(base, "-"); i > 0 {
					if j := strings.LastIndex(base[:i], "-"); j > 0 {
						return base[:j]
					}
				}
				return ""
			}
		}
	}
	return upstream
}

var (
	legacyTarSuffixes = []string{".tgz", ".tar.gz", ".tar", ".gem", ".crate"}
	legacyZipSuffixes = []string{".jar", ".war", ".ear", ".aar", ".whl", ".egg", ".zip", ".nupkg"}
)

func legacyHasSuffix(p string, suffixes []string) bool {
	p = strings.ToLower(p)
	for _, s := range suffixes {
		if strings.HasSuffix(p, s) {
			return true
		}
	}
	return false
}

// hookEcosystems are the registered ecosystems, with and without releases, and some that are not registered.
func hookEcosystems() []string {
	out := []string{"Debian:12", "Ubuntu:22.04", "Alpine:v3.20", "AlmaLinux:9", "Rocky Linux:9", "Red Hat:9",
		"Bitnami", "no such ecosystem", ""}
	return append(out, RegisteredEcosystems()...)
}

var hookNames = []string{"", "lodash", "Django_REST.framework", "zope.interface", "Foo--Bar__baz..qux", "Newtonsoft.Json",
	"Example/Lib", "github.com/BurntSushi/toml", "github.com/ReactiveX/RxSwift", "org.example:Lib", "@Babel/Core",
	"openssl", "libssl3", "openssl-libs", "ÄÖÜ-ß_İ.K", "MiXeD.Case-Name"}

func TestNormalizeNameUnchanged(t *testing.T) {
	for _, eco := range hookEcosystems() {
		for _, n := range hookNames {
			if got, want := NormalizeName(eco, n), legacyNormalizeName(eco, n); got != want {
				t.Errorf("NormalizeName(%q, %q) = %q, was %q", eco, n, got, want)
			}
		}
	}
}

// addedRPMEcosystems were registered after the move, on purpose (feat/trivy-db): the Trivy DB's, whose advisories
// name binary packages as Red Hat's do. They follow Red Hat's rules.
var addedRPMEcosystems = []string{"Amazon Linux", "SUSE Linux Enterprise", "openSUSE Leap"}

func TestMatchNamesUnchanged(t *testing.T) {
	for _, eco := range hookEcosystems() {
		for _, name := range []string{"openssl", "libssl3", ""} {
			for _, src := range []string{"", "openssl", "libssl3", "other"} {
				p := Package{Ecosystem: eco, Name: name, Source: src}
				legacy := p
				if slices.Contains(addedRPMEcosystems, baseEcosystem(eco)) {
					legacy.Ecosystem = "Red Hat"
				}
				if got, want := p.matchNames(), legacyMatchNames(legacy); !slices.Equal(got, want) {
					t.Errorf("%+v: matchNames = %v, was %v", p, got, want)
				}
			}
		}
	}
}

// TestPURLVersionAndSourceUnchanged compares versions (RPM's epoch) and source package names (source RPM file
// names) with the rules the gate and cleanup held, for every registered package URL type.
func TestPURLVersionAndSourceUnchanged(t *testing.T) {
	types := slices.Sorted(maps.Keys(PURLTypes()))
	types = append(types, "generic", "conda", "terraform")
	quals := []string{"", "epoch=0", "epoch=1", "epoch=12", "epoch=", "distro=almalinux-9&epoch=2"}
	upstreams := []string{"", "openssl", "openssl@3.0.7", "openssl-3.0.7-27.el9.src.rpm", "a-b-c-1.0-1.el9.nosrc.rpm",
		"x.src.rpm", "x-1.src.rpm", "OpenSSL-3.0.7-1.SRC.RPM", "gcc-defaults@1.203"}
	for _, typ := range types {
		for _, v := range []string{"3.0.7-27.el9", "1:3.0.7-27.el9", "1.0"} {
			for _, q := range quals {
				s := "pkg:" + typ + "/ns/name@" + v
				if q != "" {
					s += "?" + q
				}
				p, err := packageurl.FromString(s)
				if err != nil {
					t.Fatal(err)
				}
				if got, want := PURLVersion(p), legacyVersion(p); got != want {
					t.Errorf("PURLVersion(%s) = %q, was %q", s, got, want)
				}
			}
		}
		pt, _ := purlType(typ)
		for _, u := range upstreams {
			src, _, _ := strings.Cut(u, "@")
			got := src
			if pt.SourceName != nil {
				got = pt.SourceName(src)
			}
			if want := legacySourceName(typ, src); got != want {
				t.Errorf("pkg:%s: source name of %q = %q, was %q", typ, u, got, want)
			}
		}
	}
}

func TestArchiveSuffixesUnchanged(t *testing.T) {
	want := map[string]ArchiveKind{}
	for _, s := range legacyTarSuffixes {
		want[s] = TarArchive
	}
	for _, s := range legacyZipSuffixes {
		want[s] = ZipArchive
	}
	if got := ArchiveSuffixes(); !maps.Equal(got, want) {
		t.Errorf("archive suffixes = %v, were %v", got, want)
	}
	for _, p := range []string{"a.tgz", "a.tar.gz", "A.TAR.GZ", "a.tar", "a.gem", "a.crate", "a.jar", "a.war", "a.ear",
		"a.aar", "a.whl", "a.egg", "a.zip", "a.nupkg", "a.NuPkg", "a.tar.zip", "a.zip.tgz", "a.pom", "a.tar.bz2",
		"a.conda", "a.deb", "a.rpm", "a.apk", "a.jar.sha1", "index.yaml", "", ".zip", "tgz"} {
		if got, was := IsScannedArchive(p), legacyHasSuffix(p, legacyTarSuffixes) || legacyHasSuffix(p, legacyZipSuffixes); got != was {
			t.Errorf("IsScannedArchive(%q) = %v, was %v", p, got, was)
		}
		if got, was := archiveKind(p) == ZipArchive, legacyHasSuffix(p, legacyZipSuffixes); got != was {
			t.Errorf("%q read as a zip: %v, was %v", p, got, was)
		}
	}
}

func TestRegisterArchiveSuffixesRefusesMistakes(t *testing.T) {
	for _, f := range []func(){
		func() { RegisterArchiveSuffixes(ZipArchive, ".tgz") }, // registered as a tar
		func() { RegisterArchiveSuffixes(TarArchive, "tgz") },
		func() { RegisterArchiveSuffixes(TarArchive, ".TGZ") },
		func() { RegisterArchiveSuffixes(0, ".x") },
	} {
		func() {
			defer func() {
				if recover() == nil {
					t.Error("no panic")
				}
			}()
			f()
		}()
	}
	RegisterArchiveSuffixes(TarArchive, ".tgz") // the same kind again is fine
}
