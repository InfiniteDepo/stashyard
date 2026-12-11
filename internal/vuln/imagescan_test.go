// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestParseTrivy(t *testing.T) {
	report := `{"SchemaVersion":2,"Results":[
	  {"Target":"debian 12","Vulnerabilities":[
	    {"VulnerabilityID":"CVE-2026-0002","PkgName":"libb","InstalledVersion":"2.0","Severity":"MEDIUM"},
	    {"VulnerabilityID":"CVE-2026-0001","PkgName":"liba","InstalledVersion":"1.0","FixedVersion":"1.1, 2.1",
	     "Severity":"HIGH","Title":"flaw","References":["https://example.org/1"],"CVSS":{"nvd":{"V3Score":7.5}}}]},
	  {"Target":"app","Vulnerabilities":[
	    {"VulnerabilityID":"CVE-2026-0001","PkgName":"liba-dev","InstalledVersion":"1.0","FixedVersion":"1.1",
	     "Severity":"CRITICAL","CVSS":{"ghsa":{"V3Score":9.1}}},
	    {"VulnerabilityID":"CVE-2026-0003","PkgName":"libc","InstalledVersion":"3","Severity":"WEIRD"}]},
	  {"Target":"empty"}]}`
	f, err := parseTrivy([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 3 {
		t.Fatalf("findings = %+v", f)
	}
	top := f[0]
	if top.ID != "CVE-2026-0001" || top.Severity != Critical || top.Score != 9.1 ||
		strings.Join(top.Fixed, "|") != "liba 1.1|liba 2.1|liba-dev 1.1" || top.Summary != "flaw (in liba 1.0, liba-dev 1.0)" ||
		len(top.Refs) != 1 {
		t.Errorf("merged finding = %+v", top)
	}
	if f[1].ID != "CVE-2026-0002" || f[1].Severity != Medium || len(f[1].Fixed) != 0 || f[1].Summary != "in libb 2.0" {
		t.Errorf("second = %+v", f[1])
	}
	if f[2].Severity != Unknown {
		t.Errorf("unknown severity = %+v", f[2])
	}
	if _, err := parseTrivy([]byte("not json")); err == nil {
		t.Error("bad report accepted")
	}
}

func TestWriteLayout(t *testing.T) {
	dir := t.TempDir()
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	img := &Image{Digest: d("a"), MediaType: imageMediaTypes[0], Manifest: []byte("{}"), Blobs: []string{d("b"), d("b"), d("c")},
		Open: func(_ context.Context, digest string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("blob " + digest)), nil
		}}
	if err := writeLayout(context.Background(), dir, img); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"oci-layout", "index.json", "blobs/sha256/" + strings.Repeat("a", 64), "blobs/sha256/" + strings.Repeat("c", 64)} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	index, _ := os.ReadFile(filepath.Join(dir, "index.json")) // #nosec G304 -- test file
	if !strings.Contains(string(index), d("a")) || !strings.Contains(string(index), `"size":2`) {
		t.Errorf("index.json = %s", index)
	}
	img.Blobs = []string{"sha256:../../etc"}
	if err := writeLayout(context.Background(), t.TempDir(), img); err == nil {
		t.Error("invalid digest written")
	}
}
