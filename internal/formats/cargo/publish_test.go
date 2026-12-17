// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"errors"
	"strconv"
	"testing"

	"github.com/infinitedepo/stashyard/internal/unpack"
)

// crateOf builds a gzipped tarball with the given entries (name to size, zero bytes each).
func crateOf(t *testing.T, entries map[string]int64) []byte {
	t.Helper()
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, size := range entries {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: size}); err != nil {
			t.Fatal(err)
		}
		if _, err := tw.Write(make([]byte, size)); err != nil {
			t.Fatal(err)
		}
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func TestReadCrateCaps(t *testing.T) {
	defer func(n int64, e int) { maxCrateUnpacked, maxCrateEntries = n, e }(maxCrateUnpacked, maxCrateEntries)
	maxCrateUnpacked, maxCrateEntries = 1<<20, 10
	const dir = "c-1.0.0/"
	if err := readCrate(bytes.NewReader(crateOf(t, map[string]int64{dir + "Cargo.toml": 10, dir + "src/lib.rs": 10})), dir); err != nil {
		t.Errorf("a small crate: %v", err)
	}
	// A small, highly compressed entry that unpacks past the cap; its data is only skipped, never read.
	bomb := crateOf(t, map[string]int64{dir + "Cargo.toml": 10, dir + "zeros": 2 << 20})
	if len(bomb) > 64<<10 {
		t.Fatalf("the test crate is %d bytes compressed", len(bomb))
	}
	if err := readCrate(bytes.NewReader(bomb), dir); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("past the unpacked cap: %v", err)
	}
	many := map[string]int64{dir + "Cargo.toml": 1}
	for i := range 10 {
		many[dir+strconv.Itoa(i)] = 0
	}
	if err := readCrate(bytes.NewReader(crateOf(t, many)), dir); !errors.Is(err, unpack.ErrTooLarge) {
		t.Errorf("past the entry cap: %v", err)
	}
	delete(many, dir+"0")
	if err := readCrate(bytes.NewReader(crateOf(t, many)), dir); err != nil {
		t.Errorf("at the entry cap: %v", err)
	}
}
