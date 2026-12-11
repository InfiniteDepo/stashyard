// SPDX-License-Identifier: Apache-2.0

package format

import "testing"

func TestParseRange(t *testing.T) {
	cases := []struct {
		h          string
		start, end int64
		ok         bool
	}{
		{"bytes=0-9", 0, 9, true},
		{"bytes=5-", 5, 99, true},
		{"bytes=-10", 90, 99, true},
		{"bytes=-1000", 0, 99, true},
		{"bytes=90-200", 90, 99, true},
		{"bytes=100-", 0, 0, false},
		{"bytes=5-2", 0, 0, false},
		{"bytes=0-1,5-6", 0, 0, false},
		{"bytes=-0", 0, 0, false},
		{"items=0-1", 0, 0, false},
		{"bytes=x-1", 0, 0, false},
		{"bytes=1-x", 0, 0, false},
		{"bytes=5", 0, 0, false},
	}
	for _, c := range cases {
		s, e, ok := parseRange(c.h, 100)
		if ok != c.ok || (ok && (s != c.start || e != c.end)) {
			t.Errorf("parseRange(%q) = %d,%d,%v; want %d,%d,%v", c.h, s, e, ok, c.start, c.end, c.ok)
		}
	}
	if _, _, ok := parseRange("bytes=0-1", 0); ok {
		t.Error("range on empty content should fail")
	}
}

func TestETagMatches(t *testing.T) {
	if !etagMatches(`"a", W/"b"`, `"b"`) || !etagMatches("*", `"x"`) || etagMatches(`"a"`, `"b"`) {
		t.Error("etagMatches wrong")
	}
}
