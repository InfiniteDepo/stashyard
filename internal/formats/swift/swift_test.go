// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"archive/zip"
	"bytes"
	"fmt"
	"slices"
	"strings"
	"testing"
)

func pkt(s string) string { return fmt.Sprintf("%04x%s", len(s)+4, s) }

func TestGitTags(t *testing.T) {
	adv := pkt("# service=git-upload-pack\n") + "0000" +
		pkt("1111111111111111111111111111111111111111 HEAD\x00multi_ack symref=HEAD:refs/heads/main\n") +
		pkt("1111111111111111111111111111111111111111 refs/heads/main\n") +
		pkt("2222222222222222222222222222222222222222 refs/tags/1.0.0\n") +
		pkt("3333333333333333333333333333333333333333 refs/tags/v1.1.0\n") +
		pkt("4444444444444444444444444444444444444444 refs/tags/v1.1.0^{}\n") + "0000"
	tags, err := gitTags([]byte(adv))
	if err != nil || !slices.Equal(tags, []string{"1.0.0", "v1.1.0"}) {
		t.Errorf("gitTags = %q, %v", tags, err)
	}
	for _, b := range []string{"", "<html></html>", pkt("not a service line\n"), "00"} {
		if _, err := gitTags([]byte(b)); err == nil {
			t.Errorf("gitTags accepted %q", b)
		}
	}
}

func zipOf(t *testing.T, files map[string]string) []byte {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadManifests(t *testing.T) {
	for _, files := range []map[string]string{
		{"Lib-1.0.0/Package.swift": "// swift-tools-version:5.9\n", "Lib-1.0.0/Package@swift-5.8.swift": "x", "Lib-1.0.0/Sources/A/a.swift": ""},
		{"./Lib/Package.swift": "// swift-tools-version:5.9\n", "./Lib/Package@swift-5.8.swift": "x"},
	} {
		z := zipOf(t, files)
		m, err := readManifests(bytes.NewReader(z), int64(len(z)))
		if err != nil || len(m) != 2 || m["Package.swift"] != "// swift-tools-version:5.9\n" || m["Package@swift-5.8.swift"] == "" {
			t.Errorf("readManifests(%v) = %v, %v", files, m, err)
		}
	}
	for _, files := range []map[string]string{
		{"Sources/A/a.swift": ""},
		{"a/Package.swift": "x", "b/Package.swift": "y"},
		{"Lib/Sub/Package.swift": "x"},
		{"Package.swift": "x"}, // at the root: SwiftPM would strip a directory that is not there
		{"Lib/Package.swift": "x", "README.md": ""},
	} {
		z := zipOf(t, files)
		if _, err := readManifests(bytes.NewReader(z), int64(len(z))); err == nil {
			t.Errorf("readManifests(%v) found a manifest", files)
		}
	}
	if _, err := readManifests(bytes.NewReader([]byte("not a zip")), 9); err == nil {
		t.Error("readManifests read a non-zip")
	}
	many := map[string]string{"Lib/Package.swift": "x"}
	for i := range maxManifests {
		many[fmt.Sprintf("Lib/Package@swift-5.%d.swift", i)] = "x"
	}
	z := zipOf(t, many)
	if _, err := readManifests(bytes.NewReader(z), int64(len(z))); err == nil {
		t.Error("readManifests read more than maxManifests manifests")
	}
	big := strings.Repeat("x", maxManifest)
	large := map[string]string{"Lib/Package.swift": big}
	for i := range maxManifestBytes / maxManifest {
		large[fmt.Sprintf("Lib/Package@swift-6.%d.swift", i)] = big
	}
	z = zipOf(t, large)
	if _, err := readManifests(bytes.NewReader(z), int64(len(z))); err == nil {
		t.Error("readManifests read more than maxManifestBytes")
	}
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for range 2 {
		w, _ := zw.Create("Lib/Package.swift")
		_, _ = w.Write([]byte("x"))
	}
	_ = zw.Close()
	if _, err := readManifests(bytes.NewReader(b.Bytes()), int64(b.Len())); err == nil {
		t.Error("readManifests read Package.swift twice")
	}
}

func TestNames(t *testing.T) {
	for _, c := range []struct {
		scope, name string
		ok          bool
	}{
		{"mona", "LinkedList", true}, {"example-org", "swift-log", true}, {"a", "b_c", true},
		{"-mona", "x", false}, {"mo--na", "x", false}, {"mona", "-x", false}, {"_swift", "x", false}, {"mona", "a.b", false},
	} {
		if _, ok := parsePkg(c.scope, c.name); ok != c.ok {
			t.Errorf("parsePkg(%q, %q) = %v", c.scope, c.name, ok)
		}
	}
	if p, ok := githubPkg("https://github.com/Apple/swift-log.git"); !ok || p.id() != "apple.swift-log" {
		t.Errorf("githubPkg = %+v, %v", p, ok)
	}
	if p, ok := githubPkg("git@github.com:apple/swift-log.git"); !ok || p.id() != "apple.swift-log" {
		t.Errorf("githubPkg(ssh) = %+v, %v", p, ok)
	}
	for _, u := range []string{"https://gitlab.example.org/a/b", "https://github.com/a", "https://github.com/a/b/c", "https://github.com/a/b.c"} {
		if _, ok := githubPkg(u); ok {
			t.Errorf("githubPkg accepted %q", u)
		}
	}
	a, b := normalizeRepoURL("https://GitHub.com/mona/LinkedList.git/"), normalizeRepoURL("git@github.com:mona/linkedlist.git")
	if a != "github.com/mona/linkedlist" || a != b || normalizeRepoURL("ssh://git@github.com/mona/LinkedList") != a {
		t.Errorf("normalizeRepoURL = %q, %q", a, b)
	}
}

func TestPurlOf(t *testing.T) {
	p := pkg{"mona", "linkedlist"}
	for meta, want := range map[string]string{
		`{"repositoryURLs":["https://github.com/Mona/LinkedList.git"]}`:      "pkg:swift/github.com/mona/linkedlist@1.0.0",
		`{"repositoryURLs":["git@gitlab.example.org:mona/linked-list.git"]}`: "pkg:swift/gitlab.example.org/mona/linked-list@1.0.0",
		`{"repositoryURLs":["https://example.org/a/b/c"]}`:                   "pkg:swift/mona/linkedlist@1.0.0",
		`{}`: "pkg:swift/mona/linkedlist@1.0.0",
		``:   "pkg:swift/mona/linkedlist@1.0.0",
	} {
		if got := purlOf(p, "1.0.0", []byte(meta)); got != want {
			t.Errorf("purlOf(%s) = %q, want %q", meta, got, want)
		}
	}
}
