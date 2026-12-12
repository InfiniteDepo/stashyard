// SPDX-License-Identifier: Apache-2.0

package format

import "testing"

func TestPURLStale(t *testing.T) {
	for _, tc := range []struct {
		purl, distro string
		stale        bool
	}{
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-12", "debian-12", false},
		{"pkg:deb/debian/a@1.0?arch=all", "", false},
		{"pkg:deb/debian/a@1.0?arch=all", "debian-12", true},                  // stored before the distribution was set
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-11", "debian-12", true}, // changed
		{"pkg:deb/debian/a@1.0?arch=all&distro=debian-12", "", true},          // removed
		{"pkg:deb/debian/a?arch=all", "", true},                               // no version
		{"", "", true},
	} {
		if got := PURLStale(tc.purl, tc.distro); got != tc.stale {
			t.Errorf("PURLStale(%q, %q) = %v", tc.purl, tc.distro, got)
		}
	}
}
