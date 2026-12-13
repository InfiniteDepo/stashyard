// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"strings"
	"testing"
	"time"
)

func TestParseFile(t *testing.T) {
	for _, tc := range []struct {
		path string
		want coords
		ok   bool
	}{
		{"org/example/lib/1.0/lib-1.0.jar", coords{"org.example", "lib", "1.0", "1.0", "", "jar"}, true},
		{"org/example/lib/1.0/lib-1.0-sources.jar", coords{"org.example", "lib", "1.0", "1.0", "sources", "jar"}, true},
		{"org/example/lib/1.0/lib-1.0.pom.asc", coords{"org.example", "lib", "1.0", "1.0", "", "pom.asc"}, true},
		{"org/example/lib/1.0/lib-1.0.tar.gz", coords{"org.example", "lib", "1.0", "1.0", "", "tar.gz"}, true},
		{"org/example/lib/1.0/lib-1.0.module", coords{"org.example", "lib", "1.0", "1.0", "", "module"}, true},
		{"org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar", coords{"org.example", "lib", "1.0-SNAPSHOT", "1.0-SNAPSHOT", "", "jar"}, true},
		{"org/example/lib/1.0-SNAPSHOT/lib-1.0-20261201.101500-12-tests.jar",
			coords{"org.example", "lib", "1.0-SNAPSHOT", "1.0-20261201.101500-12", "tests", "jar"}, true},
		{"com/example/a-b/2.0/a-b-2.0.jar", coords{"com.example", "a-b", "2.0", "2.0", "", "jar"}, true},
		{"lib/1.0/lib-1.0.jar", coords{}, false},
		{"org/example/lib/1.0/other-1.0.jar", coords{}, false},
		{"org/example/lib/1.0/lib-1.1.jar", coords{}, false},
		{"org/example/lib/1.0/lib-1.0", coords{}, false},
		{"org/example/lib/1.0-SNAPSHOT/lib-1.0-2026.jar", coords{}, false},
		{"org/example/lib/maven-metadata.xml", coords{}, false},
	} {
		got, ok := parseFile(tc.path)
		if ok != tc.ok || got != tc.want {
			t.Errorf("parseFile(%q) = %+v, %v; want %+v, %v", tc.path, got, ok, tc.want, tc.ok)
		}
	}
	c, _ := parseFile("org/example/lib/1.0-SNAPSHOT/lib-1.0-20261201.101500-12-tests.jar")
	if ts, n, ok := c.build(); ts != "20261201.101500" || n != 12 || !ok {
		t.Errorf("build = %s %d %v", ts, n, ok)
	}
	if c.purl() != "pkg:maven/org.example/lib@1.0-20261201.101500-12" || c.dir() != "org/example/lib" {
		t.Errorf("purl = %s, dir = %s", c.purl(), c.dir())
	}
}

func TestImmutableAndChecksumPaths(t *testing.T) {
	for p, want := range map[string]bool{
		"org/example/lib/1.0/lib-1.0.jar":                            true,
		"org/example/lib/1.0-SNAPSHOT/lib-1.0-20261201.101500-1.jar": true,
		"org/example/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar":          false,
		"org/example/lib/maven-metadata.xml":                         false,
		"org/example/lib/1.0-SNAPSHOT/maven-metadata.xml":            false,
		"archetype-catalog.xml":                                      false,
	} {
		if immutable(p) != want {
			t.Errorf("immutable(%q) = %v", p, !want)
		}
	}
	if b, s, ok := splitChecksum("a/b.jar.sha512"); b != "a/b.jar" || s != "sha512" || !ok {
		t.Errorf("splitChecksum = %s %s %v", b, s, ok)
	}
	if _, _, ok := splitChecksum("a/b.jar.asc"); ok {
		t.Error(".asc is not a checksum")
	}
}

// TestVirtualPrefixFiles: a virtual repository never serves a member's prefix file, or its checksums, so Maven 3.10
// and later ask it for everything its members hold; everything else it serves from its members.
func TestVirtualPrefixFiles(t *testing.T) {
	for p, want := range map[string]bool{
		".meta/prefixes.txt":                 false,
		".meta/prefixes.txt.sha1":            false,
		".meta/prefixes.txt.md5":             false,
		".meta/prefixes.txt.sha256":          false,
		".meta/prefixes.txt.sha512":          false,
		"org/example/lib/1.0/lib-1.0.jar":    true,
		"org/example/lib/maven-metadata.xml": true,
		"org/example/.meta/prefixes.txt":     true, // only the root's is a prefix file
		".meta/prefixes.txt.asc":             true, // a signature, not a checksum: absent from the members anyway
	} {
		base, _, _ := splitChecksum(p)
		if got := virtualServes(base); got != want {
			t.Errorf("virtualServes(%q) = %v, want %v", p, got, want)
		}
	}
}

func TestMergeMetadata(t *testing.T) {
	t1 := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	a := artifactMetadata("org.example", "lib", []string{"1.10", "1.2", "2.0-SNAPSHOT"}, t1)
	b := artifactMetadata("org.example", "lib", []string{"1.9", "1.2"}, t1.Add(time.Hour))
	m := mergeMetadata([]*metadataDoc{a, b})
	v := m.Versioning
	if strings.Join(v.Versions, ",") != "1.2,1.9,1.10,2.0-SNAPSHOT" || v.Latest != "2.0-SNAPSHOT" || v.Release != "1.10" ||
		v.LastUpdated != "20260102040405" {
		t.Errorf("merged = %+v", v)
	}
	out, err := encodeMetadata(m)
	if err != nil {
		t.Fatal(err)
	}
	back, err := parseMetadata(out)
	if err != nil || back.GroupID != "org.example" || len(back.Versioning.Versions) != 4 {
		t.Errorf("round trip = %+v %v\n%s", back, err, out)
	}
	if !strings.Contains(string(out), "<versions>\n      <version>1.2</version>") {
		t.Errorf("encoding:\n%s", out)
	}
}
