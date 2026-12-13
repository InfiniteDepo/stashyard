// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func FuzzTopDir(f *testing.F) {
	// GitHub's tarballs start with a pax global header (the commit), then the top-level directory.
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for _, h := range []*tar.Header{
		{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}},
		{Typeflag: tar.TypeDir, Name: "repo-abc/", Mode: 0o755},
		{Typeflag: tar.TypeReg, Name: "repo-abc/main.tf", Mode: 0o644},
	} {
		if err := tw.WriteHeader(h); err != nil {
			f.Fatal(err)
		}
	}
	_ = tw.Close()
	_ = zw.Close()
	if top, err := topDir(bytes.NewReader(buf.Bytes())); err != nil || top != "repo-abc" {
		f.Fatalf("the seed archive's top directory = %q, %v", top, err)
	}
	f.Add(buf.Bytes())
	f.Fuzz(func(t *testing.T, b []byte) {
		top, err := topDir(bytes.NewReader(b))
		if err == nil && (top == "" || top == "." || top == ".." || strings.ContainsAny(top, "/*?[\\")) {
			t.Errorf("topDir = %q", top)
		}
	})
}

// FuzzArchiveSource turns an upstream's module download location (X-Terraform-Get) into an archive to fetch.
func FuzzArchiveSource(f *testing.F) {
	const dl = "https://registry.example.org/v1/modules/ns/name/aws/1.0.0/download"
	for _, get := range []string{
		"git::https://github.com/example-org/terraform-aws-vpc?ref=v5.0.0",
		"git::https://github.com/example-org/terraform-aws-vpc.git//modules/sub?ref=v5.0.0",
		"github.com/example-org/repo?ref=v1.2.3",
		"https://files.example.org/mod-1.0.0.tar.gz//sub?archive=tar.gz",
		"/archives/mod.zip", "git::https://github.com/example-org/repo", "s3::https://bucket.example.org/mod.zip",
	} {
		f.Add(get, dl)
	}
	f.Fuzz(func(t *testing.T, get, download string) {
		link, ext, subdir, err := archiveSource(get, download)
		if err != nil {
			return
		}
		if ext != ".zip" && ext != ".tar.gz" || !strings.HasPrefix(link, "http") {
			t.Errorf("archiveSource(%q, %q) = %q %q", get, download, link, ext)
		}
		if strings.HasPrefix(subdir, "/") || subdir == ".." || strings.HasPrefix(subdir, "../") {
			t.Errorf("archiveSource(%q, %q) gives the directory %q", get, download, subdir)
		}
	})
}

// FuzzDocumentChecks runs the checks a remote applies to upstream registry documents.
func FuzzDocumentChecks(f *testing.F) {
	for _, doc := range []string{`{"modules.v1":"/v1/modules/","providers.v1":"/v1/providers/"}`,
		`{"modules":[{"versions":[{"version":"1.0.0"}]}]}`, `{"versions":[{"version":"1.0.0","protocols":["5.0"]}]}`,
		`{"filename":"terraform-provider-x_1.0.0_linux_amd64.zip","download_url":"https://registry.example.org/x.zip","shasum":"` +
			strings.Repeat("a", 64) + `"}`} {
		f.Add([]byte(doc))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_ = checkObject(b)
		_ = checkModuleVersions(b)
		_ = checkProviderVersions(b)
		_ = checkProviderDownload(b)
	})
}

func FuzzFileNames(f *testing.F) {
	for _, s := range []string{"1.2.3.tar.gz", "1.2.3.zip", "latest.tar.gz", "terraform-provider-Widget_1.0.0-RC1_linux_amd64.zip",
		"terraform-provider-widget_1.0.0_linux_amd64.zip"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if v, ext, ok := moduleFile(s); ok && v+ext != s {
			t.Errorf("moduleFile(%q) = %q %q", s, v, ext)
		}
		_ = canonicalProviderFile(s)
		sortVersions(strings.Split(s, "."))
	})
}
