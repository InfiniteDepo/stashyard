// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"testing"
)

func TestArchiveSource(t *testing.T) {
	const dl = "https://registry.example.org/v1/modules/ns/name/aws/1.0.0/download"
	for _, c := range []struct {
		get, link, ext, subdir string
		ok                     bool
	}{
		{"git::https://github.com/example-org/terraform-aws-vpc?ref=v5.0.0",
			"https://codeload.github.com/example-org/terraform-aws-vpc/tar.gz/v5.0.0", ".tar.gz", "*", true},
		{"git::https://github.com/example-org/terraform-aws-vpc.git//modules/sub?ref=v5.0.0",
			"https://codeload.github.com/example-org/terraform-aws-vpc/tar.gz/v5.0.0", ".tar.gz", "*/modules/sub", true},
		{"github.com/example-org/repo?ref=v1.2.3", "https://codeload.github.com/example-org/repo/tar.gz/v1.2.3", ".tar.gz", "*", true},
		{"https://files.example.org/mod-1.0.0.tar.gz//sub?archive=tar.gz", "https://files.example.org/mod-1.0.0.tar.gz", ".tar.gz", "sub", true},
		{"/archives/mod.zip", "https://registry.example.org/archives/mod.zip", ".zip", "", true},
		{"git::https://github.com/example-org/repo", "", "", "", false}, // no ref
		{"git::https://gitlab.example.org/a/b?ref=v1", "", "", "", false},
		{"s3::https://bucket.example.org/mod.zip", "", "", "", false},
		{"https://files.example.org/mod", "", "", "", false}, // not an archive
	} {
		link, ext, subdir, err := archiveSource(c.get, dl)
		if (err == nil) != c.ok || (c.ok && (link != c.link || ext != c.ext || subdir != c.subdir)) {
			t.Errorf("archiveSource(%q) = %q %q %q %v", c.get, link, ext, subdir, err)
		}
	}
}

func TestNames(t *testing.T) {
	if v, ext, ok := moduleFile("1.2.3.tar.gz"); !ok || v != "1.2.3" || ext != ".tar.gz" {
		t.Error("moduleFile(1.2.3.tar.gz)")
	}
	for _, f := range []string{"latest.tar.gz", "1.2.tar.gz", "1.2.3.tgz"} {
		if _, _, ok := moduleFile(f); ok {
			t.Errorf("moduleFile(%q) ok", f)
		}
	}
	m := providerFileRE.FindStringSubmatch("terraform-provider-widget_1.0.0_linux_amd64.zip")
	if m == nil || m[1] != "widget" || m[2] != "1.0.0" || m[3] != "linux" || m[4] != "amd64" {
		t.Errorf("provider file = %v", m)
	}
	if !(module{"example-org", "vpc", "aws"}).valid() || (module{"a__b", "vpc", "aws"}).valid() == false {
		t.Error("module part validation")
	}
	if (provider{"Registry.Example.org", "ns", "t"}).valid() {
		t.Error("an upper-case host is valid")
	}
}

func TestTopDir(t *testing.T) {
	tgz := func(entries ...*tar.Header) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		for _, h := range entries {
			if err := tw.WriteHeader(h); err != nil {
				t.Fatal(err)
			}
		}
		_ = tw.Close()
		_ = zw.Close()
		return buf.Bytes()
	}
	// GitHub's tarballs start with a pax global header (the commit), then the top-level directory.
	gh := tgz(&tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}},
		&tar.Header{Typeflag: tar.TypeDir, Name: "repo-abc/", Mode: 0o755},
		&tar.Header{Typeflag: tar.TypeReg, Name: "repo-abc/main.tf", Mode: 0o644})
	if top, err := topDir(bytes.NewReader(gh)); err != nil || top != "repo-abc" {
		t.Errorf("topDir = %q, %v", top, err)
	}
	for _, name := range []string{"../evil/", "/"} {
		if top, err := topDir(bytes.NewReader(tgz(&tar.Header{Typeflag: tar.TypeDir, Name: name, Mode: 0o755}))); err == nil {
			t.Errorf("topDir(%q) = %q, want an error", name, top)
		}
	}
	if _, err := topDir(bytes.NewReader([]byte("not gzip"))); err == nil {
		t.Error("topDir of garbage succeeded")
	}
}
