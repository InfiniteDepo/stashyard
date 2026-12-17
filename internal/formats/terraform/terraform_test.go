// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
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
	// Global headers before the first entry are capped in number.
	var many []*tar.Header
	for range maxTopDirEntries {
		many = append(many, &tar.Header{Typeflag: tar.TypeXGlobalHeader, Name: "pax_global_header", PAXRecords: map[string]string{"comment": "abc"}})
	}
	many = append(many, &tar.Header{Typeflag: tar.TypeDir, Name: "repo-abc/", Mode: 0o755})
	if _, err := topDir(bytes.NewReader(tgz(many...))); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("topDir after %d global headers: %v", maxTopDirEntries, err)
	}
	if top, err := topDir(bytes.NewReader(tgz(many[1:]...))); err != nil || top != "repo-abc" {
		t.Errorf("topDir after %d global headers = %q, %v", maxTopDirEntries-1, top, err)
	}
}

func TestDocumentChecks(t *testing.T) {
	for _, c := range []struct {
		name  string
		check func([]byte) error
		doc   string
		ok    bool
	}{
		{"object", checkObject, `{"modules.v1":"/v1/modules/"}`, true},
		{"not an object", checkObject, `[]`, false},
		{"module versions", checkModuleVersions, `{"modules":[{"versions":[{"version":"1.0.0"}]}]}`, true},
		{"no modules", checkModuleVersions, `{}`, false},
		{"errors", checkModuleVersions, `{"errors":["Not Found"]}`, false},
		{"a module without versions", checkModuleVersions, `{"modules":[{}]}`, false},
		{"provider versions", checkProviderVersions, `{"versions":[]}`, true},
		{"no provider versions", checkProviderVersions, `{}`, false},
		{"download", checkProviderDownload, `{"filename":"terraform-provider-x_1.0.0_linux_amd64.zip","download_url":"https://registry.example.org/x.zip","shasum":"` +
			strings.Repeat("a", 64) + `"}`, true},
		{"download without shasum", checkProviderDownload, `{"filename":"terraform-provider-x_1.0.0_linux_amd64.zip","download_url":"https://registry.example.org/x.zip"}`, false},
		{"download with a short shasum", checkProviderDownload, `{"filename":"terraform-provider-x_1.0.0_linux_amd64.zip","download_url":"https://registry.example.org/x.zip","shasum":"abc"}`, false},
	} {
		if err := c.check([]byte(c.doc)); (err == nil) != c.ok {
			t.Errorf("%s: err = %v, want ok %v", c.name, err, c.ok)
		}
	}
}

func TestFileSourceNeverDowngrades(t *testing.T) {
	h := &handler{svc: &format.Services{}}
	rp := &repo.Repository{Name: "r", Kind: repo.Remote, Remote: &repo.RemoteConfig{URL: "https://registry.example.org", Username: "u"}}
	for _, c := range []struct {
		link, want string
	}{
		{"https://registry.example.org/files/a.zip", "https://registry.example.org/files/a.zip"},
		{"http://registry.example.org/files/a.zip", ""}, // the upstream's own host, but over plain http
		{"https://files.example.org/a.zip", ""},         // not in remote.fileHosts
	} {
		_, got, err := h.fileSource(rp, c.link)
		if (err == nil) != (c.want != "") || got != c.want {
			t.Errorf("fileSource(%q) = %q, %v; want %q", c.link, got, err, c.want)
		}
	}
}

func TestCanonicalProviderFile(t *testing.T) {
	if got := canonicalProviderFile("terraform-provider-Widget_1.0.0-RC1_linux_amd64.zip"); got != "terraform-provider-widget_1.0.0-RC1_linux_amd64.zip" {
		t.Errorf("canonicalProviderFile = %q", got)
	}
}
