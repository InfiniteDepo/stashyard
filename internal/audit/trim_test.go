// SPDX-License-Identifier: Apache-2.0

package audit_test

import (
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/infinitedepo/stashyard/internal/audit"
)

func TestTrim(t *testing.T) {
	for _, in := range []string{
		"", "dana", strings.Repeat("a", audit.MaxNameBytes), strings.Repeat("a", 100*1024),
		strings.Repeat("é", 200), strings.Repeat("😀", 100), "bad \xff\xfe bytes", strings.Repeat("\xff", 1000),
	} {
		got := audit.Trim(in)
		if len(got) > audit.MaxNameBytes || !utf8.ValidString(got) {
			t.Errorf("Trim(%d bytes) = %d bytes, valid UTF-8 %v", len(in), len(got), utf8.ValidString(got))
		}
		if len(in) <= audit.MaxNameBytes && utf8.ValidString(in) && got != in {
			t.Errorf("Trim(%q) = %q, want it unchanged", in, got)
		}
		if len(in) > audit.MaxNameBytes && utf8.ValidString(in) && (!strings.HasSuffix(got, "…") ||
			!strings.HasPrefix(in, strings.TrimSuffix(got, "…"))) {
			t.Errorf("Trim(%d bytes) = %q, want a prefix and …", len(in), got)
		}
	}
}
