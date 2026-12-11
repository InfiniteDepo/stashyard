// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestNames(t *testing.T) {
	for _, v := range []string{"1", "1.2.3", "2024.01.15", "1.0.0-rc.1", "4.3.12"} {
		if !versionRE.MatchString(v) {
			t.Errorf("version %q refused", v)
		}
	}
	for _, v := range []string{"", "v1", "1..2", "../1", "1.0/2"} {
		if versionRE.MatchString(v) {
			t.Errorf("version %q accepted", v)
		}
	}
	if !validBox("generic", "alpine318") || validBox("..", "x") || validBox("a", "b/c") || validBox("", "x") {
		t.Error("validBox")
	}
	b := box{"corp", "web"}
	if got := b.filePath("1.0.0", "virtualbox", "amd64"); got != "corp/web/1.0.0/virtualbox/amd64.box" {
		t.Errorf("filePath = %s", got)
	}
	if got := b.purl("1.0.0"); got != "pkg:vagrant/corp/web@1.0.0" {
		t.Errorf("purl = %s", got)
	}
}

func TestSortVersions(t *testing.T) {
	vs := []string{"1.9.0", "1.10.0", "1.10.0.rc1", "2.0"}
	sortVersions(vs, func(s string) string { return s })
	if want := []string{"2.0", "1.10.0", "1.10.0.rc1", "1.9.0"}; !slices.Equal(vs, want) {
		t.Errorf("sortVersions = %v, want %v", vs, want)
	}
}

func TestValidChecksum(t *testing.T) {
	if !validChecksum("sha256", strings.Repeat("a", 64)) || !validChecksum("sha1", strings.Repeat("0", 40)) ||
		!validChecksum("md5", strings.Repeat("0", 32)) || !validChecksum("sha512", strings.Repeat("0", 128)) {
		t.Error("a valid checksum refused")
	}
	for _, c := range [][2]string{{"sha256", strings.Repeat("a", 40)}, {"sha256", strings.Repeat("g", 64)}, {"crc32", "00000000"}, {"", ""}} {
		if validChecksum(c[0], c[1]) {
			t.Errorf("checksum %v accepted", c)
		}
	}
}

func TestBoxLocation(t *testing.T) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://boxes.example.org", FileHosts: []string{"files.example.org"}}}
	for _, ok := range []string{"https://boxes.example.org/a/b.box", "https://files.example.org/x.box"} {
		if _, err := boxLocation(rp, ok); err != nil {
			t.Errorf("%s: %v", ok, err)
		}
	}
	for _, bad := range []string{"http://boxes.example.org/a.box", "http://files.example.org/x.box", "https://elsewhere.example.org/x.box",
		"https://192.0.2.1/x.box", "/relative.box", "file:///etc/passwd"} {
		if _, err := boxLocation(rp, bad); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
}
