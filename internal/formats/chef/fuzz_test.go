// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"net/url"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

const fuzzMetadataJSON = `{"name":"corp_tools","version":"1.2.0","maintainer":"Corp","description":"Tools",` +
	`"license":"Apache-2.0","dependencies":{"apt":">= 7.0.0","Yum":"~> 7.4"},"platforms":{"ubuntu":">= 20.04"}}`

const fuzzMetadataRB = "name 'corp_tools'\nversion \"1.2.0\" # the release\nmaintainer 'Corp'\n" +
	"depends 'apt', '>= 7.0.0'\ndepends(\"yum\")\nsupports 'ubuntu'\nlong_description IO.read(File.join(File.dirname(__FILE__), 'README.md'))\n"

// entry is a tarball entry: a regular file unless typ says otherwise.
type entry struct {
	name, body string
	typ        byte
}

// fuzzCookbook is a cookbook tarball with the entries given, in that order.
func fuzzCookbook(f testing.TB, entries ...entry) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, e := range entries {
		hdr := &tar.Header{Name: e.name, Mode: 0o644, Size: int64(len(e.body)), Typeflag: e.typ}
		switch e.typ {
		case 0:
			hdr.Typeflag = tar.TypeReg
		case tar.TypeSymlink, tar.TypeLink:
			hdr.Linkname, hdr.Size = e.body, 0
		case tar.TypeDir, tar.TypeFifo:
			hdr.Size = 0
		}
		if err := tw.WriteHeader(hdr); err != nil {
			f.Fatal(err)
		}
		if hdr.Size > 0 {
			_, _ = tw.Write([]byte(e.body))
		}
	}
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return b.Bytes()
}

func fuzzSeeds(f testing.TB) [][]byte {
	return [][]byte{
		fuzzCookbook(f, entry{name: "corp_tools/", typ: tar.TypeDir}, entry{name: "corp_tools/metadata.json", body: fuzzMetadataJSON},
			entry{name: "corp_tools/metadata.rb", body: fuzzMetadataRB}, entry{name: "corp_tools/recipes/default.rb", body: "package 'x'"}),
		fuzzCookbook(f, entry{name: "./corp_tools/metadata.rb", body: fuzzMetadataRB},
			entry{name: "corp_tools/test/fixtures/cookbooks/other/metadata.json", body: `{"name":"other","version":"9.9.9"}`}),
	}
}

func FuzzReadCookbook(f *testing.F) {
	for _, b := range fuzzSeeds(f) {
		if m, err := readCookbook(bytes.NewReader(b)); err != nil || m.Name != "corp_tools" || m.Version != "1.2.0" {
			f.Fatalf("the seed tarball does not read: %+v, %v", m, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := readCookbook(bytes.NewReader(b))
		if err != nil {
			return
		}
		// A version a share accepts names a path the download reads back.
		if n, v, ok := parseArchivePath(archivePath(m.Name, m.Version)); !ok || n != m.Name || v != m.Version {
			t.Errorf("%s %s is stored as %s, which reads as %q %q %v", m.Name, m.Version, archivePath(m.Name, m.Version), n, v, ok)
		}
	})
}

func FuzzParseMetadataRB(f *testing.F) {
	for _, s := range []string{fuzzMetadataRB, "name \"#{x}\"\nversion '1.0'", "version('1.0.0')\ndepends 'a', \"> 1\" , ''",
		"version \"1.0\\\"\"", "version '1.0' if true"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, err := parseMetadataRB([]byte(s))
		if err != nil {
			return
		}
		if len(m.Dependencies) > maxDeps || len(m.Description) > maxField {
			t.Errorf("parseMetadataRB kept %d dependencies, a %d-byte description", len(m.Dependencies), len(m.Description))
		}
		if strings.Contains(m.Name, "#{") || strings.Contains(m.Version, "#{") {
			t.Errorf("parseMetadataRB read an interpolation: %+v", m)
		}
	})
}

func FuzzCanonicalVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.2", "01.02.03", "1_2_3", "1.2.3.4", "1.2.", "", "999999999.0.0", "1.0.0\n"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, ok := canonicalVersion(s)
		if !ok {
			return
		}
		// The canonical form is a fixed point, and what the stored path reads back.
		if again, ok := canonicalVersion(c); !ok || again != c {
			t.Errorf("canonicalVersion(%q) = %q, which reads as %q %v", s, c, again, ok)
		}
		if _, v, ok := parseArchivePath(archivePath("x", c)); !ok || v != c {
			t.Errorf("version %q is stored at a path that reads as %q %v", c, v, ok)
		}
	})
}

func FuzzParseUniverse(f *testing.F) {
	for _, s := range []string{`{"apt":{"7.5.0":{"location_type":"opscode","location_path":"https://supermarket.chef.io:443/api/v1",` +
		`"download_url":"https://supermarket.chef.io:443/api/v1/cookbooks/apt/versions/7.5.0/download","dependencies":{}}}}`,
		`{"Apt":{"1.0":{"location_type":"supermarket"}},"apt":{"1.0.0":{"location_type":"opscode","dependencies":{"A":"1"}}}}`,
		`{"x":{"1.0.0":{"location_type":"uri"}}}`, `[]`, `{"x":null}`} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		doc, err := parseUniverse([]byte(s))
		if err != nil {
			return
		}
		for name, versions := range doc.Cookbooks {
			if !nameRE.MatchString(name) || len(versions) == 0 {
				t.Errorf("parseUniverse kept %q with %d versions", name, len(versions))
			}
			for v := range versions {
				if c, ok := canonicalVersion(v); !ok || c != v {
					t.Errorf("parseUniverse kept %s %q", name, v)
				}
			}
		}
	})
}

// FuzzUpstreamLink resolves a link an upstream gives, which must stay on its host.
func FuzzUpstreamLink(f *testing.F) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://supermarket.example.org"}}
	for _, l := range []string{"/api/v1/cookbooks/apt/versions/1.0.0/download", "https://supermarket.example.org:443/x",
		"https://registry.example.org/x", "http://supermarket.example.org/x", "//registry.example.org/x",
		"/\\registry.example.org/x", "/@registry.example.org", "https://supermarket.example.org:8443/x"} {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, link string) {
		u, err := upstreamLink(rp, link)
		if err != nil {
			return
		}
		// What is fetched is the result as a URL: on the upstream's scheme, host and port.
		if p, perr := url.Parse(u); perr != nil || p.Scheme != "https" || p.Hostname() != "supermarket.example.org" ||
			(p.Port() != "" && p.Port() != "443") || p.User != nil {
			t.Errorf("upstreamLink(%q) = %q, not on https://supermarket.example.org", link, u)
		}
	})
}
