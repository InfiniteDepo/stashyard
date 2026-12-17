// SPDX-License-Identifier: Apache-2.0

package vuln_test

import (
	"bytes"
	"context"
	"errors"
	"testing"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/unpack"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// TestImportZipCaps checks that an OSV export over the entry cap, or whose records unpack to more than the total cap
// together, is refused and leaves the feed as it was.
func TestImportZipCaps(t *testing.T) {
	ctx := context.Background()
	st := vuln.NewStore(dbtest.New(t))
	data := npmFixture(t) // three records
	if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(data), int64(len(data)), "etag-1"); err != nil {
		t.Fatal(err)
	}
	gen, _ := st.Generation(ctx)
	next := zipOf(t, osv("GHSA-new0-0000-0000", nil, "npm", "minimist", "CRITICAL", map[string]string{"introduced": "0"}),
		osv("GHSA-new1-0000-0000", nil, "npm", "other", "LOW", map[string]string{"introduced": "0"}))
	for name, caps := range map[string]struct {
		entries  int
		unpacked int64
	}{"entries": {1, 1 << 30}, "unpacked": {10, 100}} {
		restore := vuln.SetOSVCaps(caps.entries, caps.unpacked)
		_, err := st.ImportZip(ctx, "npm", bytes.NewReader(next), int64(len(next)), "etag-2")
		restore()
		if !errors.Is(err, unpack.ErrTooLarge) || !errors.Is(err, vuln.ErrInvalidFeed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if g, _ := st.Generation(ctx); g != gen {
		t.Errorf("a refused export changed the feed")
	}
	if _, err := st.ImportZip(ctx, "npm", bytes.NewReader(next), int64(len(next)), "etag-2"); err != nil {
		t.Errorf("within the caps: %v", err)
	}
}
