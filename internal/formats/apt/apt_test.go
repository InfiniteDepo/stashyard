// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

func tarOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, name := range slices.Sorted(maps.Keys(files)) {
		body := files[name]
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
	}
	_ = tw.Close()
	return buf.Bytes()
}

// arOf builds an ar archive as dpkg-deb does.
func arOf(members ...[2]string) []byte {
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range members {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", m[0], "0", "0", "0", "100644", len(m[1]))
		b.WriteString(m[1])
		if len(m[1])%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

func compress(t *testing.T, kind string, b []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	switch kind {
	case ".gz":
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(b)
		_ = zw.Close()
	case ".xz":
		zw, err := xz.NewWriter(&buf)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = zw.Write(b)
		_ = zw.Close()
	case ".zst":
		zw, _ := zstd.NewWriter(&buf)
		_, _ = zw.Write(b)
		_ = zw.Close()
	default:
		return b
	}
	return buf.Bytes()
}

func TestReadDeb(t *testing.T) {
	control := "Package: hello\nVersion: 1:1.0-1\nArchitecture: amd64\nMaintainer: Owner <owner@example.com>\n" +
		"Description: says hello\n a longer description\n .\n with a blank line\n"
	for _, kind := range []string{"", ".gz", ".xz", ".zst"} {
		deb := arOf([2]string{"debian-binary", "2.0\n"},
			[2]string{"control.tar" + kind, string(compress(t, kind, tarOf(t, map[string]string{"./control": control, "./md5sums": ""})))},
			[2]string{"data.tar.gz", string(compress(t, ".gz", tarOf(t, map[string]string{"./usr/bin/hello": "#!/bin/sh\n"})))})
		c, err := readDeb(bytes.NewReader(deb))
		if err != nil {
			t.Fatalf("control.tar%s: %v", kind, err)
		}
		if c.get("Package") != "hello" || c.get("version") != "1:1.0-1" ||
			c.get("Description") != "says hello\n a longer description\n .\n with a blank line" {
			t.Errorf("control.tar%s: %+v", kind, c)
		}
		var b bytes.Buffer
		c.write(&b)
		if b.String() != control {
			t.Errorf("rewritten control = %q", b.String())
		}
	}
	for name, deb := range map[string][]byte{
		"not ar":      []byte("hello"),
		"no control":  arOf([2]string{"debian-binary", "2.0\n"}, [2]string{"data.tar.gz", "x"}),
		"two stanzas": arOf([2]string{"control.tar", string(tarOf(t, map[string]string{"./control": "Package: a\n\nPackage: b\n"}))}),
		"bad line":    arOf([2]string{"control.tar", string(tarOf(t, map[string]string{"./control": "no colon here\n"}))}),
		"bomb": arOf([2]string{"control.tar.gz", string(compress(t, ".gz",
			tarOf(t, map[string]string{"./big": strings.Repeat("\x00", maxControlTar+1), "./control": "Package: a\n"})))}),
	} {
		if _, err := readDeb(bytes.NewReader(deb)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestPoolPathAndNames(t *testing.T) {
	c := paragraph{{"Package", "libfoo1"}, {"Source", "libfoo (1.2-1)"}, {"Version", "2:1.2-1"}, {"Architecture", "arm64"}}
	if p := poolPath("main", c); p != "pool/main/libf/libfoo/libfoo1_1.2-1_arm64.deb" {
		t.Errorf("poolPath = %s", p)
	}
	c = paragraph{{"Package", "hello"}, {"Version", "1.0"}, {"Architecture", "all"}}
	if p := poolPath("contrib", c); p != "pool/contrib/h/hello/hello_1.0_all.deb" {
		t.Errorf("poolPath = %s", p)
	}
	if pkg, v, a, ok := splitDebName("curl_7.88.1-10%2Bdeb12u5_amd64.deb"); !ok || pkg != "curl" || v != "7.88.1-10+deb12u5" || a != "amd64" {
		t.Errorf("splitDebName = %s %s %s %v", pkg, v, a, ok)
	}
	for _, bad := range []string{"curl.deb", "a_b_c_d.deb", "curl_1.0_amd64.udeb"} {
		if _, _, _, ok := splitDebName(bad); ok {
			t.Errorf("splitDebName(%q) accepted", bad)
		}
	}
	if got := purlOf(paragraph{{"Package", "hello"}, {"Version", "1:1.0"}, {"Architecture", "amd64"}}, repo.Distro{}); got != "pkg:deb/debian/hello@1:1.0?arch=amd64" {
		t.Errorf("purl = %s", got)
	}
}

// TestPURLPlacesPackages checks that a repository's distribution and a package's source make package URLs the
// vulnerability gate can match against Debian and Ubuntu advisories, which name source packages.
func TestPURLPlacesPackages(t *testing.T) {
	for _, tc := range []struct {
		dist                   string
		c                      paragraph
		purl, eco, src, srcVer string
	}{
		{"debian:12", paragraph{{"Package", "libssl3"}, {"Source", "openssl (3.0.11-1)"}, {"Version", "3.0.11-1~deb12u2"}, {"Architecture", "amd64"}},
			"pkg:deb/debian/libssl3@3.0.11-1~deb12u2?arch=amd64&distro=debian-12&upstream=openssl%403.0.11-1", "Debian:12", "openssl", "3.0.11-1"},
		{"debian:12", paragraph{{"Package", "libssl3"}, {"Source", "openssl"}, {"Version", "3.0.11-1"}, {"Architecture", "amd64"}},
			"pkg:deb/debian/libssl3@3.0.11-1?arch=amd64&distro=debian-12&upstream=openssl", "Debian:12", "openssl", ""},
		// The source version is kept where it differs: gcc 4:12.2.0-3 is built from gcc-defaults 1.203.
		{"debian:12", paragraph{{"Package", "gcc"}, {"Source", "gcc-defaults (1.203)"}, {"Version", "4:12.2.0-3"}, {"Architecture", "amd64"}},
			"pkg:deb/debian/gcc@4:12.2.0-3?arch=amd64&distro=debian-12&upstream=gcc-defaults%401.203", "Debian:12", "gcc-defaults", "1.203"},
		// A binNMU: the package's own source, at another version.
		{"debian:12", paragraph{{"Package", "openssl"}, {"Source", "openssl (3.0.11-1)"}, {"Version", "3.0.11-1+b1"}, {"Architecture", "amd64"}},
			"pkg:deb/debian/openssl@3.0.11-1%2Bb1?arch=amd64&distro=debian-12&upstream=openssl%403.0.11-1", "Debian:12", "openssl", "3.0.11-1"},
		{"debian:bookworm", paragraph{{"Package", "openssl"}, {"Source", "openssl"}, {"Version", "3.0.11-1"}, {"Architecture", "amd64"}},
			"pkg:deb/debian/openssl@3.0.11-1?arch=amd64&distro=debian-bookworm", "Debian:12", "", ""},
		{"ubuntu:22.04", paragraph{{"Package", "libssl3"}, {"Source", "openssl"}, {"Version", "3.0.2-0ubuntu1.10"}, {"Architecture", "arm64"}},
			"pkg:deb/ubuntu/libssl3@3.0.2-0ubuntu1.10?arch=arm64&distro=ubuntu-22.04&upstream=openssl", "Ubuntu:22.04", "openssl", ""},
		{"debian:12", paragraph{{"Package", "hello"}, {"Version", "1.0"}, {"Architecture", "all"}},
			"pkg:deb/debian/hello@1.0?arch=all&distro=debian-12", "Debian:12", "", ""},
	} {
		d, err := repo.ParseDistribution("apt", tc.dist)
		if err != nil {
			t.Fatal(err)
		}
		got := purlOf(tc.c, d)
		if got != tc.purl {
			t.Errorf("purlOf(%s) = %s, want %s", tc.dist, got, tc.purl)
		}
		pkg, err := vuln.ParsePURL(got)
		if err != nil || pkg.Ecosystem != tc.eco || pkg.Source != tc.src || pkg.SourceVersion != tc.srcVer {
			t.Errorf("ParsePURL(%s) = %+v, %v", got, pkg, err)
		}
	}
	// Without a distribution the gate cannot place the package.
	if _, err := vuln.ParsePURL(purlOf(paragraph{{"Package", "hello"}, {"Version", "1.0"}, {"Architecture", "all"}}, repo.Distro{})); !errors.Is(err, vuln.ErrUnsupported) {
		t.Errorf("unplaced purl: %v", err)
	}
}

func TestParseRelease(t *testing.T) {
	rel, err := parseRelease([]byte("Origin: Debian\nSuite: stable\nDate: Sat, 09 Nov 2026 10:00:00 UTC\n" +
		"Components: main contrib\nArchitectures: amd64 arm64\nSHA256:\n" +
		" " + strings.Repeat("a", 64) + " 123 main/binary-amd64/Packages.xz\n" +
		" " + strings.Repeat("b", 64) + " 5 main/binary-amd64/Packages\n" +
		" nothex 1 main/x\n " + strings.Repeat("c", 64) + " 1 ../escape\n"))
	if err != nil {
		t.Fatal(err)
	}
	if len(rel.sha256) != 2 || rel.sha256["main/binary-amd64/Packages.xz"].size != 123 {
		t.Errorf("sha256 = %+v", rel.sha256)
	}
	if !rel.date.Equal(time.Date(2026, 11, 9, 10, 0, 0, 0, time.UTC)) {
		t.Errorf("date = %v", rel.date)
	}
	if got := fieldList(rel.fields, "Components"); len(got) != 2 || got[1] != "contrib" {
		t.Errorf("components = %v", got)
	}
}

func TestSignatures(t *testing.T) {
	e, err := openpgp.NewEntity("Stashyard apt repository test", "", "",
		nil)
	if err != nil {
		t.Fatal(err)
	}
	at := time.Now().UTC().Truncate(time.Second)
	release := []byte("Origin: Stashyard\nSuite: stable\n")
	in, det, err := sign(e, release, at)
	if err != nil {
		t.Fatal(err)
	}
	in2, det2, _ := sign(e, release, at)
	if !bytes.Equal(in, in2) || !bytes.Equal(det, det2) {
		t.Error("signing the same Release at the same time differs")
	}
	block, _ := clearsign.Decode(in)
	if block == nil || !bytes.Equal(bytes.TrimRight(block.Plaintext, "\n"), bytes.TrimRight(release, "\n")) {
		t.Fatal("InRelease does not hold the Release")
	}
	ring := openpgp.EntityList{e}
	if _, err := block.VerifySignature(ring, nil); err != nil {
		t.Errorf("InRelease: %v", err)
	}
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, bytes.NewReader(release), bytes.NewReader(det), nil); err != nil {
		t.Errorf("Release.gpg: %v", err)
	}

	r := &seedReader{seed: []byte("seed")}
	a, b := make([]byte, 50), make([]byte, 50)
	_, _ = r.Read(a)
	_, _ = (&seedReader{seed: []byte("seed")}).Read(b)
	if !bytes.Equal(a, b) {
		t.Error("seedReader is not deterministic")
	}
}

func TestReadParagraphsIsLinear(t *testing.T) {
	var b strings.Builder
	b.WriteString("Package: big\nDescription: x\n")
	for range 200000 { // 1.2 MB of continuation lines
		b.WriteString(" line\n")
	}
	start := time.Now()
	var got paragraph
	if err := readParagraphs(strings.NewReader(b.String()), func(p paragraph) error { got = p; return nil }); err != nil {
		t.Fatal(err)
	}
	if d := time.Since(start); d > 2*time.Second {
		t.Errorf("took %v", d)
	}
	if n := strings.Count(got.get("Description"), "\n"); n != 200000 {
		t.Errorf("description has %d lines", n)
	}
	if readParagraphs(strings.NewReader("Package: a\nX: "+strings.Repeat("y", maxLine+1)+"\n"), func(paragraph) error { return nil }) == nil {
		t.Error("an overlong line was accepted")
	}
}
