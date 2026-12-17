// SPDX-License-Identifier: Apache-2.0

package artifactory

import "testing"

// TestGAVCMatch: a file matches GAVC coordinates by the Maven layout, <g as folders>/<a>/<v>/<a>-<v>[-<c>].<ext>,
// each coordinate exactly or by * and ? patterns, and a unique snapshot's file by its base version.
func TestGAVCMatch(t *testing.T) {
	const jar = "org/acme/lib/1.0/lib-1.0.jar"
	for _, c := range []struct {
		path, g, a, v, c string
		want             bool
	}{
		{jar, "org.acme", "lib", "1.0", "", true},
		{jar, "org.acme", "", "", "", true},
		{jar, "", "lib", "", "", true},
		{jar, "", "", "1.0", "", true},
		{jar, "org.*", "l?b", "1.*", "", true},
		{jar, "org", "lib", "1.0", "", false}, // the group is the whole folder path
		{jar, "acme", "", "", "", false},
		{jar, "org.acme", "lib", "1.0.1", "", false},
		{jar, "", "li", "", "", false},
		{jar, "", "", "", "sources", false},
		{"org/acme/lib/1.0/lib-1.0-sources.jar", "org.acme", "lib", "1.0", "sources", true},
		{"org/acme/lib/1.0/lib-1.0-sources.jar", "", "", "", "src*", false},
		{"org/acme/lib/1.0/lib-1.0-sources.jar", "", "lib", "1.0", "", true}, // no c: any classifier
		{"org/acme/lib/1.0/lib-1.0.tar.gz", "", "lib", "1.0", "", true},
		{"org/acme/lib/1.0/lib-1.0.pom", "", "lib", "1.0", "", true},
		{"org/acme/lib/1.0-SNAPSHOT/lib-1.0-20261216.101500-3.jar", "", "lib", "1.0-SNAPSHOT", "", true},
		{"org/acme/lib/1.0-SNAPSHOT/lib-1.0-20261216.101500-3-tests.jar", "", "lib", "1.0-SNAPSHOT", "tests", true},
		{"org/acme/lib/1.0-SNAPSHOT/lib-1.0-SNAPSHOT.jar", "", "lib", "1.0-SNAPSHOT", "", true},
		{"org/acme/lib/1.0-SNAPSHOT/lib-1.0-2026.jar", "", "lib", "1.0-SNAPSHOT", "", false},
		// Not in the layout: metadata, a file of another artifact, too short a path, no extension.
		{"org/acme/lib/maven-metadata.xml", "", "lib", "", "", false},
		{"org/acme/lib/1.0/other-1.0.jar", "", "", "", "", false},
		{"lib/1.0/lib-1.0.jar", "", "lib", "", "", false},
		{"org/acme/lib/1.0/lib-1.0", "", "lib", "", "", false},
		{"org/acme/lib/1.0/lib-1.0-.jar", "", "lib", "", "", false},
		{"org/acme/lib/1.0/lib-1.0x.jar", "", "lib", "1.0", "", false},
	} {
		if got := gavcMatch(c.path, c.g, c.a, c.v, c.c); got != c.want {
			t.Errorf("gavcMatch(%q, g=%q a=%q v=%q c=%q) = %v, want %v", c.path, c.g, c.a, c.v, c.c, got, c.want)
		}
	}
}

// TestResultDetail: X-Result-Detail is a comma list of info and properties, in any case, over one header or several.
func TestResultDetail(t *testing.T) {
	for _, c := range []struct {
		headers []string
		want    detail
		bad     bool
	}{
		{nil, detail{}, false},
		{[]string{"info"}, detail{info: true}, false},
		{[]string{"info, properties"}, detail{true, true}, false},
		{[]string{"Properties", "INFO"}, detail{true, true}, false},
		{[]string{" , info ,"}, detail{info: true}, false},
		{[]string{"info, stats"}, detail{}, true},
	} {
		got, err := resultDetail(c.headers)
		if (err != nil) != c.bad || !c.bad && got != c.want {
			t.Errorf("resultDetail(%q) = %+v, %v", c.headers, got, err)
		}
	}
}
