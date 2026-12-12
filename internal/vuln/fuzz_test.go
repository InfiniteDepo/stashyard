// SPDX-License-Identifier: Apache-2.0

package vuln

import "testing"

func FuzzParsePURL(f *testing.F) {
	for _, s := range []string{"pkg:npm/lodash@4.17.20", "pkg:npm/%40types/node@1", "pkg:deb/debian/openssl@3.0.11-1?distro=debian-12",
		"pkg:maven/org.apache.logging.log4j/log4j-core@2.14.1", "pkg:", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = ParsePURL(s) })
}

func FuzzParseCondaVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.0rc1", "2!1.0.post1", "1.0_dev", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseCondaVersion(s) })
}
