// SPDX-License-Identifier: Apache-2.0

package ansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

func targz(t *testing.T, files map[string]string, order ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, name := range order {
		body := files[name]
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

func TestParseFilename(t *testing.T) {
	c, v, ok := parseFilename("community-general-14.1.0.tar.gz")
	if !ok || c != (coll{"community", "general"}) || v != "14.1.0" {
		t.Errorf("parseFilename = %v %q %v", c, v, ok)
	}
	if c, v, ok := parseFilename("ns-with_under-1.0.0-rc.1.tar.gz"); !ok || c.name != "with_under" || v != "1.0.0-rc.1" {
		t.Errorf("a pre-release: %v %q %v", c, v, ok)
	}
	for _, f := range []string{"ns-name-1.0.tar.gz", "NS-name-1.0.0.tar.gz", "ns-name-1.0.0.zip", "_ns-name-1.0.0.tar.gz", "ns-name.tar.gz", ""} {
		if _, _, ok := parseFilename(f); ok {
			t.Errorf("parseFilename(%q) accepted", f)
		}
	}
	if got := (coll{"a", "b"}).archivePath("1.2.3"); got != "a/b/a-b-1.2.3.tar.gz" {
		t.Errorf("archivePath = %s", got)
	}
}

func TestReadManifest(t *testing.T) {
	m := `{"collection_info":{"namespace":"corp","name":"tools","version":"1.0.0"}}`
	b, err := readManifest(bytes.NewReader(targz(t, map[string]string{"MANIFEST.json": m, "README.md": "x"}, "README.md", "MANIFEST.json")))
	if err != nil || string(b) != m {
		t.Fatalf("readManifest = %q, %v", b, err)
	}
	if _, err := readManifest(bytes.NewReader(targz(t, map[string]string{"sub/MANIFEST.json": m}, "sub/MANIFEST.json"))); err == nil {
		t.Error("a manifest outside the root was accepted")
	}
	two := targz(t, map[string]string{"MANIFEST.json": m, "./MANIFEST.json": m}, "MANIFEST.json", "./MANIFEST.json")
	if _, err := readManifest(bytes.NewReader(two)); err == nil || !strings.Contains(err.Error(), "more than one") {
		t.Errorf("two manifests: %v", err)
	}
	if _, err := readManifest(strings.NewReader("not gzip")); err == nil {
		t.Error("not a .tar.gz was accepted")
	}
	old := maxUnpacked
	maxUnpacked = 10
	defer func() { maxUnpacked = old }()
	big := targz(t, map[string]string{"big": strings.Repeat("x", 100), "MANIFEST.json": m}, "big", "MANIFEST.json")
	if _, err := readManifest(bytes.NewReader(big)); err == nil {
		t.Error("an archive over the unpacked cap was accepted")
	}
}

func TestSameHost(t *testing.T) {
	base := "https://galaxy.example.org/api/v3/collections/a/b/versions/?limit=100"
	if u, err := sameHost(base, "/api/v3/plugin/x/versions/?limit=100&offset=100"); err != nil ||
		u != "https://galaxy.example.org/api/v3/plugin/x/versions/?limit=100&offset=100" {
		t.Errorf("sameHost = %q, %v", u, err)
	}
	for _, l := range []string{"https://registry.example.org/x", "http://galaxy.example.org/x", "//registry.example.org/x"} {
		if _, err := sameHost(base, l); err == nil {
			t.Errorf("sameHost accepted %q", l)
		}
	}
}
