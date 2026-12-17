// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"testing"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

// zeroEntryTar builds a tar of the given entries, each holding size zero bytes.
func zeroEntryTar(t *testing.T, size int64, names ...string) []byte {
	t.Helper()
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range names {
		if err := tw.WriteHeader(&tar.Header{Name: n, Typeflag: tar.TypeReg, Mode: 0o644, Size: size}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

// TestExtractCapsSkippedData checks that data the extraction skips, which the write budget does not see, still
// counts against what a gzipped tar may unpack to.
func TestExtractCapsSkippedData(t *testing.T) {
	// The root entry is skipped, not written.
	_, err := extract(t, gz(t, zeroEntryTar(t, 8<<20, ".")), testLimits)
	wantUnscannable(t, err, "scan limit")
	// A small skipped entry is fine.
	if _, err := extract(t, gz(t, zeroEntryTar(t, 1<<10, ".")), testLimits); err != nil {
		t.Errorf("a small skipped entry: %v", err)
	}
}

func TestExtractTrivyArchiveCaps(t *testing.T) {
	gzipped := func(b []byte) []byte {
		var out bytes.Buffer
		zw := gzip.NewWriter(&out)
		_, _ = zw.Write(b)
		_ = zw.Close()
		return out.Bytes()
	}
	// An entry other than trivy.db and metadata.json, skipped, past the cap of trivy.db's size and the slack.
	big := gzipped(zeroEntryTar(t, 1<<20+trivyArchiveSlack, "junk"))
	if _, _, err := extractTrivyArchive(bytes.NewReader(big), t.TempDir(), 1<<20); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("skipped data past the cap: %v", err)
	}
	names := make([]string, maxTrivyEntries+1)
	for i := range names {
		names[i] = "junk" + strconv.Itoa(i)
	}
	many := gzipped(zeroEntryTar(t, 0, names...))
	if _, _, err := extractTrivyArchive(bytes.NewReader(many), t.TempDir(), 1<<20); !errors.Is(err, unpack.ErrTooLarge) ||
		!errors.Is(err, ErrInvalidTrivyDB) {
		t.Errorf("too many entries: %v", err)
	}
}
