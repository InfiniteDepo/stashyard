// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"strings"
	"testing"
	"unicode/utf8"
)

func TestClipKeepsValidUTF8(t *testing.T) {
	// A summary whose 500th byte falls inside a three-byte character (the feed import failed on one).
	s := strings.Repeat("a", 499) + "’s quoted"
	got := clip(s, 500)
	if !utf8.ValidString(got) || got != strings.Repeat("a", 499) {
		t.Errorf("clip = %q", got[490:])
	}
	if got := clip("nul\x00byte", 500); got != "nulbyte" {
		t.Errorf("clip = %q", got)
	}
	if got := clip("short", 500); got != "short" {
		t.Errorf("clip = %q", got)
	}
}
