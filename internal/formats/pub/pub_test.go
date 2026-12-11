// SPDX-License-Identifier: Apache-2.0

package pub

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

func tarGz(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write([]byte(body)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestPubspec(t *testing.T) {
	y, err := readPubspec(bytes.NewReader(tarGz(t, map[string]string{"lib/a.dart": "x", "./pubspec.yaml": "name: hello\nversion: 1.2.3+4\nenvironment:\n  sdk: ^3.0.0\n"})))
	if err != nil {
		t.Fatal(err)
	}
	spec, name, version, err := parsePubspec(y)
	if err != nil || name != "hello" || version != "1.2.3+4" || string(spec) != `{"environment":{"sdk":"^3.0.0"},"name":"hello","version":"1.2.3+4"}` {
		t.Errorf("parsePubspec = %s, %q, %q, %v", spec, name, version, err)
	}
	if _, err := readPubspec(bytes.NewReader(tarGz(t, map[string]string{"pkg/pubspec.yaml": "name: x"}))); err == nil {
		t.Error("readPubspec found a pubspec.yaml below the root")
	}
	two := tarGz(t, map[string]string{"pubspec.yaml": "name: a\nversion: 1.0.0\n", "./pubspec.yaml": "name: b\nversion: 1.0.0\n"})
	if _, err := readPubspec(bytes.NewReader(two)); err == nil {
		t.Error("readPubspec accepted two root pubspec.yaml entries")
	}
	defer func(n int64) { maxUnpacked = n }(maxUnpacked)
	maxUnpacked = 1 << 20
	var big bytes.Buffer
	zw := gzip.NewWriter(&big)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "zeros", Mode: 0o644, Size: maxUnpacked + 1, Typeflag: tar.TypeReg})
	_, _ = tw.Write(make([]byte, maxUnpacked+1))
	_ = tw.Close()
	_ = zw.Close()
	if _, err := readPubspec(bytes.NewReader(big.Bytes())); err == nil || !strings.Contains(err.Error(), "unpacked") {
		t.Errorf("readPubspec of a huge archive = %v", err)
	}
	if _, err := readPubspec(bytes.NewReader([]byte("not gzip"))); err == nil {
		t.Error("readPubspec read a non-archive")
	}
	for _, y := range []string{"name: Hello\nversion: 1.0.0\n", "name: _x\nversion: 1.0.0\n", "name: hello\nversion: 1.0\n",
		"name: hello\n", "- a list\n", "name: class\nversion: 1.0.0\n"} {
		if _, _, _, err := parsePubspec([]byte(y)); err == nil {
			t.Errorf("parsePubspec accepted %q", y)
		}
	}
}

func TestLatest(t *testing.T) {
	vs := []version{{Version: "1.0.0"}, {Version: "1.10.0"}, {Version: "2.0.0-dev.1"}, {Version: "1.9.0"}, {Version: "3.0.0", Retracted: true}}
	if got := latest(vs); got.Version != "1.10.0" {
		t.Errorf("latest = %s", got.Version)
	}
	if got := latest([]version{{Version: "1.0.0-dev"}, {Version: "1.0.0-beta"}}); got.Version != "1.0.0-dev" {
		t.Errorf("latest of pre-releases = %s", got.Version)
	}
	if got := latest([]version{{Version: "1.0.0", Retracted: true}}); got.Version != "1.0.0" {
		t.Errorf("latest of retracted = %s", got.Version)
	}
}

func TestCheckListing(t *testing.T) {
	check := checkListing("path")
	if err := check([]byte(`{"name":"path","versions":[{"version":"1.0.0","archive_url":"https://pub.dev/a.tar.gz","pubspec":{}}]}`)); err != nil {
		t.Errorf("checkListing = %v", err)
	}
	for _, b := range []string{`{"name":"other","versions":[]}`, `{"name":"path"}`, `<html></html>`, `[]`, `{"name":"path","versions":[]}`,
		`{"name":"path","versions":[{"version":"latest","archive_url":"https://pub.dev/a.tar.gz","pubspec":{}}]}`,
		`{"name":"path","versions":[{"version":"1.0.0","pubspec":{}}]}`} {
		if check([]byte(b)) == nil {
			t.Errorf("checkListing accepted %s", b)
		}
	}
}

func TestFileSource(t *testing.T) {
	h := &handler{}
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://pub.dev", Username: "u"}}
	for _, c := range []struct{ link, want string }{
		{"https://pub.dev/api/archives/path-1.9.1.tar.gz", "https://pub.dev/api/archives/path-1.9.1.tar.gz"},
		{"https://storage.googleapis.com/pub-packages/packages/path-1.9.1.tar.gz", "https://storage.googleapis.com/pub-packages/packages/path-1.9.1.tar.gz"},
		{"http://storage.googleapis.com/x.tar.gz", ""},
		{"https://files.example.org/x.tar.gz", ""},
		{"ftp://pub.dev/x.tar.gz", ""},
	} {
		up, got, err := h.fileSource(rp, c.link)
		if got != c.want || (err == nil) != (c.want != "") {
			t.Errorf("fileSource(%s) = %q, %v", c.link, got, err)
		}
		if err == nil && got != "" && up.Header != nil {
			t.Errorf("fileSource(%s) sends the API's Accept header", c.link)
		}
		if err == nil && c.link != c.want {
			t.Errorf("fileSource(%s) rewrote the link", c.link)
		}
		if err == nil && got != "" && (up.Username != "") != (got[:16] == "https://pub.dev/") {
			t.Errorf("fileSource(%s) credentials: %q", c.link, up.Username)
		}
	}
}
