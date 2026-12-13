// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func FuzzReadManifests(f *testing.F) {
	for _, files := range []map[string]string{
		{"Lib-1.0.0/Package.swift": "// swift-tools-version:5.9\n", "Lib-1.0.0/Package@swift-5.8.swift": "x", "Lib-1.0.0/Sources/A/a.swift": ""},
		{"./Lib/Package.swift": "// swift-tools-version:5.9\n", "./Lib/Package@swift-5.8.swift": "x"},
	} {
		var b bytes.Buffer
		zw := zip.NewWriter(&b)
		for name, body := range files {
			w, err := zw.Create(name)
			if err != nil {
				f.Fatal(err)
			}
			_, _ = w.Write([]byte(body))
		}
		if err := zw.Close(); err != nil {
			f.Fatal(err)
		}
		if m, err := readManifests(bytes.NewReader(b.Bytes()), int64(b.Len())); err != nil || len(m) != 2 {
			f.Fatalf("the seed archive does not read: %v, %v", m, err)
		}
		f.Add(b.Bytes())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := readManifests(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return
		}
		if _, ok := m["Package.swift"]; !ok || len(m) > maxManifests {
			t.Errorf("readManifests read %d manifests, Package.swift among them: %v", len(m), ok)
		}
		for name, body := range m {
			if !manifestRE.MatchString(name) || len(body) > maxManifest {
				t.Errorf("readManifests read %q (%d bytes)", name, len(body))
			}
			_ = toolsVersionRE.FindStringSubmatch(body)
		}
	})
}

// FuzzGitTags reads a GitHub upstream's ref advertisement, and its tags as versions, as remoteVersions does.
func FuzzGitTags(f *testing.F) {
	adv := pkt("# service=git-upload-pack\n") + "0000" +
		pkt("1111111111111111111111111111111111111111 HEAD\x00multi_ack symref=HEAD:refs/heads/main\n") +
		pkt("1111111111111111111111111111111111111111 refs/heads/main\n") +
		pkt("2222222222222222222222222222222222222222 refs/tags/1.0.0\n") +
		pkt("3333333333333333333333333333333333333333 refs/tags/v1.1.0\n") +
		pkt("4444444444444444444444444444444444444444 refs/tags/v1.1.0^{}\n") + "0000"
	if tags, err := gitTags([]byte(adv)); err != nil || len(tags) != 2 {
		f.Fatalf("the seed advertisement does not read: %q, %v", tags, err)
	}
	f.Add([]byte(adv))
	f.Add([]byte("00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		tags, err := gitTags(b)
		if err != nil {
			return
		}
		for _, tag := range tags {
			_ = versionRE.MatchString(strings.TrimPrefix(tag, "v"))
		}
	})
}

func FuzzLinkNext(f *testing.F) {
	f.Add(`<https://registry.example.org/mona/lib?page=2>; rel="next", <https://registry.example.org/mona/lib?page=9>; rel="last"`)
	f.Add(`<x>;rel=next;title="a,b"`)
	f.Fuzz(func(t *testing.T, h string) {
		_ = linkNext(h)
	})
}

// FuzzRepoURL covers source repository URLs, from identifiers queries and release metadata, and package IDs.
func FuzzRepoURL(f *testing.F) {
	for _, s := range []string{"https://github.com/Apple/swift-log.git", "git@github.com:apple/swift-log.git",
		"ssh://git@github.com/mona/LinkedList", "https://gitlab.example.org/a/b", "https://github.com/a/b.c", "mona.LinkedList"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if p, ok := githubPkg(s); ok {
			if q, ok := parseID(p.id()); !ok || q != p {
				t.Errorf("githubPkg(%q) = %+v, whose ID %q reads as %+v, %v", s, p, p.id(), q, ok)
			}
		}
		_ = normalizeRepoURL(s)
		// As release metadata names it, and as the metadata itself.
		u, _ := json.Marshal(s)
		p := pkg{"mona", "linkedlist"}
		for _, meta := range []string{`{"repositoryURLs":[` + string(u) + `]}`, s} {
			if purl := purlOf(p, "1.0.0", []byte(meta)); !strings.HasPrefix(purl, "pkg:swift/") || !strings.HasSuffix(purl, "@1.0.0") {
				t.Errorf("purlOf(%s) = %q", meta, purl)
			}
		}
	})
}
