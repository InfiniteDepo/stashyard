// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/formats/rpm/rpmtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

func TestReadPackage(t *testing.T) {
	pkg := rpmtest.Build(tags("hello", "1.0", "1.el9", "x86_64"), []byte("payload"))
	m, err := readPackage(bytes.NewReader(pkg))
	if err != nil {
		t.Fatal(err)
	}
	if m.fileName() != "hello-1.0-1.el9.x86_64.rpm" || m.Epoch != "0" || m.Installed != 1234 || m.BuildTime != 1700000000 {
		t.Errorf("meta = %+v", m)
	}
	if m.HeaderStart != 200 || m.HeaderEnd <= m.HeaderStart {
		t.Errorf("header range %d-%d", m.HeaderStart, m.HeaderEnd)
	}
	if len(m.Requires) != 2 || m.Requires[0] != (dep{Name: "/bin/sh", Pre: true}) ||
		m.Requires[1] != (dep{Name: "glibc", Flags: "GE", Epoch: "2", Ver: "2.34"}) {
		t.Errorf("requires = %+v", m.Requires)
	}
	if m.Provides[0] != (dep{Name: "hello", Flags: "EQ", Epoch: "0", Ver: "1.0", Rel: "1.el9"}) {
		t.Errorf("provides = %+v", m.Provides)
	}
	if len(m.Files) != 3 || m.Files[0] != (file{Path: "/usr/bin/hello"}) || m.Files[1] != (file{Path: "/usr/share/doc", Type: "dir"}) {
		t.Errorf("files = %+v", m.Files)
	}
	if len(m.Changelogs) != 1 || m.Changelogs[0].Text != "- first release" {
		t.Errorf("changelogs = %+v", m.Changelogs)
	}

	// Corruption is caught by the digests.
	bad := bytes.Clone(pkg)
	bad[len(bad)-1] ^= 1
	if _, err := readPackage(bytes.NewReader(bad)); err == nil || !strings.Contains(err.Error(), "payload") {
		t.Errorf("a changed payload: %v", err)
	}
	bad = bytes.Clone(pkg)
	bad[m.HeaderEnd-3] ^= 1
	if _, err := readPackage(bytes.NewReader(bad)); err == nil {
		t.Error("a changed header was accepted")
	}
	for name, b := range map[string][]byte{
		"not rpm":      []byte("hello"),
		"bad name":     rpmtest.Build(tags("bad name", "1.0", "1", "x86_64"), nil),
		"dash version": rpmtest.Build(tags("x", "1-0", "1", "x86_64"), nil),
		"truncated":    pkg[:200],
	} {
		if _, err := readPackage(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// Source packages have no SOURCERPM and the arch "src".
	src := tags("hello", "1.0", "1", "x86_64")
	for i, tg := range src {
		if tg.Tag == tagSourceRPM {
			src = append(src[:i], src[i+1:]...)
			break
		}
	}
	if m, err := readPackage(bytes.NewReader(rpmtest.Build(src, nil))); err != nil || m.fileName() != "hello-1.0-1.src.rpm" {
		t.Errorf("source package: %v %v", m, err)
	}
}

func TestSplitFile(t *testing.T) {
	n, v, r, a, ok := splitFile("python3-foo-bar-1.2.3-4.el9_2.noarch.rpm")
	if !ok || n != "python3-foo-bar" || v != "1.2.3" || r != "4.el9_2" || a != "noarch" {
		t.Errorf("= %s %s %s %s %v", n, v, r, a, ok)
	}
	for _, f := range []string{"foo.rpm", "foo-1.noarch.rpm", "-1-1.x86_64.rpm", "a-1-1.x86_64.deb"} {
		if _, _, _, _, ok := splitFile(f); ok {
			t.Errorf("%s accepted", f)
		}
	}
}

// TestMetadataRoundTrip writes a local package's metadata and reads it back as an upstream's: the raw contents
// copied into merged metadata, and the fields the server uses.
func TestMetadataRoundTrip(t *testing.T) {
	pkg := rpmtest.Build(tags("hello", "1.0", "1", "x86_64"), []byte("payload"))
	m, err := readPackage(bytes.NewReader(pkg))
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(pkg)
	l := &local{meta: m, pkgid: hex.EncodeToString(sum[:]), size: int64(len(pkg)), href: "Packages/hello-1.0-1.x86_64.rpm", mtime: 1700000001}
	var b bytes.Buffer
	b.WriteString(primaryRoot(1))
	l.writePrimary(&b)
	b.WriteString("</metadata>\n")
	var got []*upstreamPkg
	if err := eachPackage(bytes.NewReader(b.Bytes()), func(p *upstreamPkg) error { got = append(got, p); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("%d packages", len(got))
	}
	p := got[0]
	if p.Name != "hello" || p.Version.Rel != "1" || p.Checksum.Value != l.pkgid || p.Size.Package != int64(len(pkg)) ||
		p.Location.Href != l.href || len(p.Provides) != 2 || p.Provides[1].Name != "libhello.so.1()(64bit)" ||
		p.SourceRPM != "hello-1.0-1.src.rpm" {
		t.Errorf("parsed %+v", p)
	}
	inner := string(p.Inner)
	for _, want := range []string{"<rpm:entry name=\"glibc\" flags=\"GE\" epoch=\"2\" ver=\"2.34\"/>", "<file>/usr/bin/hello</file>",
		"Says hello &amp; more &lt;tags&gt;.", "<rpm:header-range"} {
		if !strings.Contains(inner, want) {
			t.Errorf("inner lacks %q:\n%s", want, inner)
		}
	}
	if strings.Contains(inner, "README") || strings.Contains(inner, "rpmlib(") {
		t.Errorf("primary lists a non-primary file or an rpmlib requirement:\n%s", inner)
	}

	b.Reset()
	b.WriteString(filelistsRoot(1))
	l.writeFilelists(&b)
	b.WriteString("</filelists>\n")
	var refs []*pkgRef
	if err := eachPackage(bytes.NewReader(b.Bytes()), func(p *pkgRef) error { refs = append(refs, p); return nil }); err != nil {
		t.Fatal(err)
	}
	if len(refs) != 1 || refs[0].Pkgid != l.pkgid || !strings.Contains(string(refs[0].Inner), `<file type="dir">/usr/share/doc</file>`) {
		t.Errorf("filelists = %+v", refs)
	}

	md, err := parseRepomd([]byte(`<repomd xmlns="` + nsRepo + `"><revision>1</revision><data type="primary"><checksum type="sha256">ab</checksum>` +
		`<location href="repodata/ab-primary.xml.gz"/><timestamp>5</timestamp><size>9</size></data></repomd>`))
	if err != nil {
		t.Fatal(err)
	}
	if d, ok := md.file("ab-primary.xml.gz"); !ok || d.Type != "primary" || d.Size != 9 || d.Checksum.Value != "ab" {
		t.Errorf("repomd = %+v", md)
	}
}

func TestSplitEVR(t *testing.T) {
	for in, want := range map[string][3]string{"1.0": {"0", "1.0", ""}, "2:1.0-3": {"2", "1.0", "3"}, "1.0-3.el9": {"0", "1.0", "3.el9"}} {
		if e, v, r := splitEVR(in); [3]string{e, v, r} != want {
			t.Errorf("%s = %s %s %s", in, e, v, r)
		}
	}
}

func TestValidDir(t *testing.T) {
	for d, want := range map[string]bool{"": true, "el9/x86_64": true, "repodata": false, "a/repodata/b": false, "_rpm": false,
		"a//b": false, "../x": false, "a/b/c/d/e/f/g/h/i": false} {
		if validDir(d) != want {
			t.Errorf("validDir(%q) = %v", d, !want)
		}
	}
}

// tags are a small package's header, with the provides a few tests check.
func tags(name, version, release, arch string) []rpmtest.Tag {
	return rpmtest.Tags(name, version, release, arch, "libhello.so.1()(64bit)")
}

// TestPURLPlacesPackages checks that a repository's distribution and a package's source RPM make package URLs the
// vulnerability gate matches against Rocky Linux and AlmaLinux advisories.
func TestPURLPlacesPackages(t *testing.T) {
	for _, tc := range []struct {
		dist, purl, eco string
	}{
		{"rocky:9", "pkg:rpm/rocky-linux/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=rocky-linux-9&epoch=1&upstream=openssl", "Rocky Linux:9"},
		{"almalinux:8", "pkg:rpm/almalinux/openssl-libs@3.0.7-27.el9?arch=x86_64&distro=almalinux-8&epoch=1&upstream=openssl", "AlmaLinux:8"},
	} {
		d, err := repo.ParseDistribution("rpm", tc.dist)
		if err != nil {
			t.Fatal(err)
		}
		got := purlOf("openssl-libs", "1", "3.0.7", "27.el9", "x86_64", "openssl-3.0.7-27.el9.src.rpm", d)
		if got != tc.purl {
			t.Errorf("purlOf(%s) = %s, want %s", tc.dist, got, tc.purl)
		}
		pkg, err := vuln.ParsePURL(got)
		if err != nil || pkg.Ecosystem != tc.eco || pkg.Name != "openssl-libs" || pkg.Source != "openssl" || pkg.Version != "1:3.0.7-27.el9" {
			t.Errorf("ParsePURL(%s) = %+v, %v", got, pkg, err)
		}
	}
	// A subpackage with a version of its own names no upstream: its source's advisories have the source's versions.
	d, _ := repo.ParseDistribution("rpm", "rocky:9")
	if got := purlOf("perl-Carp", "", "1.50", "460.el9", "noarch", "perl-5.32.1-480.el9.src.rpm", d); strings.Contains(got, "upstream") {
		t.Errorf("subpackage purl = %s", got)
	}
	// The source package itself names no upstream; without a distribution the gate cannot place a package.
	if got := purlOf("openssl", "", "3.0.7", "27.el9", "x86_64", "openssl-3.0.7-27.el9.src.rpm", repo.Distro{}); got != "pkg:rpm/openssl@3.0.7-27.el9?arch=x86_64" {
		t.Errorf("purl = %s", got)
	} else if _, err := vuln.ParsePURL(got); !errors.Is(err, vuln.ErrUnsupported) {
		t.Errorf("unplaced purl: %v", err)
	}
}
