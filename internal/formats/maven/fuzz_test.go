// SPDX-License-Identifier: Apache-2.0

package maven

import "testing"

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func FuzzParseMetadata(f *testing.F) {
	f.Add([]byte(`<metadata><groupId>g</groupId><artifactId>a</artifactId><versioning><latest>1</latest><versions><version>1</version></versions></versioning></metadata>`))
	f.Add([]byte(`<metadata modelVersion="1.1.0"><versioning><snapshotVersions><snapshotVersion><value>1-2</value></snapshotVersion></snapshotVersions></versioning></metadata>`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseMetadata(b) })
}

func FuzzParseFile(f *testing.F) {
	for _, s := range []string{"org/example/lib/1.0/lib-1.0.jar", "org/example/lib/1.0-SNAPSHOT/lib-1.0-20240101.010101-1-sources.jar",
		"org/example/lib/maven-metadata.xml.sha1", "a/b", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		_, _ = parseFile(p)
		_, _, _ = splitChecksum(p)
	})
}
