// SPDX-License-Identifier: Apache-2.0

package cleanup

// legacyDistroScope and the tables it reads are a frozen copy of the per-type version scopes internal/cleanup held
// centrally, before each format registered its own (RegisterScope). The test compares the registered scopes with
// it, so moving them changed no behavior. Do not change it to make a test pass. The formats register at init time;
// formats_test.go links them all into this test binary.

import (
	"path"
	"strings"
	"testing"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/vuln"
)

var (
	legacyUnscopedTypes        = map[string]bool{"cocoapods": true}
	legacyFolderScopedTypes    = map[string]bool{"cran": true, "swift": true}
	legacyQualifierScopedTypes = map[string]string{"huggingface": "repository_type"}
)

func legacyDistroScope(it *Item, p packageurl.PackageURL) string {
	if q, ok := legacyQualifierScopedTypes[p.Type]; ok {
		return "\x00" + p.Qualifiers.Map()[q]
	}
	if legacyFolderScopedTypes[p.Type] {
		return "\x00" + path.Dir(it.Path)
	}
	if p.Type == "vagrant" {
		return "\x00" + path.Base(path.Dir(it.Path)) + "\x00" + path.Base(it.Path)
	}
	if _, ok := vuln.LookupVersionOrder(p.Type); !ok || legacyUnscopedTypes[p.Type] {
		return ""
	}
	q := p.Qualifiers.Map()
	return "\x00" + path.Dir(it.Path) + "\x00" + q["arch"] + "\x00" + q["os"]
}

// TestScopesUnchanged compares every package URL type's version scope with the central rules it replaced, and
// the version keys and versions cleanup ranks by.
func TestScopesUnchanged(t *testing.T) {
	types := []string{"apk", "deb", "rpm", "conda", "terraform", "ansible", "cocoapods", "vagrant", "cran", "swift",
		"huggingface", "npm", "pypi", "maven", "golang", "nuget", "cargo", "gem", "composer", "conan", "pub", "generic",
		"docker", "oci", "helm", "hex", "no-such-type"}
	paths := []string{"x", "main/x86_64/pkg-1.0.apk", "pool/main/o/openssl/openssl_3.0.11-1_amd64.deb",
		"org/box/1.0.0/virtualbox/amd64.box", "src/contrib/pkg_1.0.tar.gz", "bin/linux/4.4/pkg_1.0.tar.gz",
		"scope/name/1.0.0.zip", "Pod/1.0.0/Pod.zip", "a/b/c/d/e.whl"}
	quals := []string{"", "?arch=amd64", "?arch=arm64&os=linux", "?repository_type=dataset",
		"?distro=debian-12&arch=amd64", "?epoch=1&distro=almalinux-9", "?os=darwin"}
	for _, typ := range types {
		for _, p := range paths {
			for _, q := range quals {
				s := "pkg:" + typ + "/ns/name@1.0" + q
				pu, err := packageurl.FromString(s)
				if err != nil {
					t.Fatal(err)
				}
				it := &Item{Path: p, PURL: s}
				if got, want := scopeOf(it, pu), legacyDistroScope(it, pu); got != want {
					t.Errorf("scope of %s at %s = %q, was %q", s, p, strings.ReplaceAll(got, "\x00", "|"),
						strings.ReplaceAll(want, "\x00", "|"))
				}
			}
		}
	}
	// The version cleanup ranks a package without a release by: RPM's epoch orders before the version.
	for s, want := range map[string]string{
		"pkg:rpm/almalinux/openssl@3.0.7-27.el9?epoch=1":   "1:3.0.7-27.el9",
		"pkg:rpm/almalinux/openssl@3.0.7-27.el9?epoch=0":   "3.0.7-27.el9",
		"pkg:rpm/almalinux/openssl@1:3.0.7-27.el9?epoch=2": "1:3.0.7-27.el9",
		"pkg:deb/debian/openssl@3.0.11-1?epoch=1":          "3.0.11-1",
		"pkg:conda/numpy@1.26.0?epoch=1":                   "1.26.0",
	} {
		if got := versionOf(&Item{Path: "x", PURL: s}).version; got != want {
			t.Errorf("version of %s = %q, want %q", s, got, want)
		}
	}
}

// TestVersionOrderWithoutScopeIsDistroScoped: a package URL type with a version order of its own but no registered
// scope keeps its versions per folder, architecture and operating system, as cleanup did before formats
// registered scopes, so keeping the newest arm64 build never deletes the only amd64 one.
func TestVersionOrderWithoutScopeIsDistroScoped(t *testing.T) {
	const typ = "x-test-unscoped-order"
	vuln.RegisterVersionOrder(typ, vuln.VersionOrder{Compare: vuln.Dotted})
	for _, q := range []string{"?arch=amd64", "?arch=arm64&os=linux", ""} {
		s := "pkg:" + typ + "/ns/name@1.0" + q
		pu, err := packageurl.FromString(s)
		if err != nil {
			t.Fatal(err)
		}
		it := &Item{Path: "main/x/name-1.0.pkg", PURL: s}
		if got, want := scopeOf(it, pu), "\x00"+strings.Join(DistroScope(it.Path, pu), "\x00"); got != want {
			t.Errorf("scope of %s = %q, want %q", s, got, want)
		}
	}
	// Without a version order, a type has no scope.
	pu, _ := packageurl.FromString("pkg:x-test-no-order/ns/name@1.0?arch=amd64")
	if got := scopeOf(&Item{Path: "a/b"}, pu); got != "" {
		t.Errorf("scope without a version order = %q", got)
	}
}

func TestRegisterScopeRefusesMistakes(t *testing.T) {
	for _, f := range []func(){
		func() { RegisterScope("deb", DistroScope) }, // registered by apt
		func() { RegisterScope("", DistroScope) },
		func() { RegisterScope("x-test", nil) },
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
}
