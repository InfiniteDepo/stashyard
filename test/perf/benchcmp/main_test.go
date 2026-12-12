// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"strings"
	"testing"
)

const baseOut = `goos: linux
BenchmarkHotPaths/manifest-4   	   17446	     70000 ns/op	   14651 B/op	     191 allocs/op
BenchmarkHotPaths/manifest-4   	   15760	     90000 ns/op	   14650 B/op	     191 allocs/op
BenchmarkHotPaths/manifest-4   	   15760	     80000 ns/op	   14650 B/op	     191 allocs/op
BenchmarkHotPaths/blob-1MiB-4  	    3012	    400000 ns/op	2705.86 MB/s	   47844 B/op	     194 allocs/op
PASS
`

func mustParse(t *testing.T, s string) map[string]*result {
	t.Helper()
	r, err := parse(strings.NewReader(s))
	if err != nil {
		t.Fatal(err)
	}
	return r
}

func TestCompare(t *testing.T) {
	base := mustParse(t, baseOut)
	if m := median(base["BenchmarkHotPaths/manifest"].ns); m != 80000 {
		t.Fatalf("median = %v", m)
	}
	if a := median(base["BenchmarkHotPaths/blob-1MiB"].allocs); a != 194 {
		t.Fatalf("allocs = %v (MB/s must not shift the pairs)", a)
	}

	same := mustParse(t, strings.ReplaceAll(baseOut, "-4 ", "-2 "))
	if f := compare(io.Discard, base, same, 2, 1.5); len(f) != 0 {
		t.Errorf("same results failed: %v", f)
	}
	slow := mustParse(t, strings.ReplaceAll(baseOut, "400000 ns/op", "900000 ns/op"))
	if f := compare(io.Discard, base, slow, 2, 1.5); len(f) != 1 || f[0] != "BenchmarkHotPaths/blob-1MiB" {
		t.Errorf("2.25x slower = %v", f)
	}
	allocs := mustParse(t, strings.ReplaceAll(baseOut, "191 allocs/op", "400 allocs/op"))
	if f := compare(io.Discard, base, allocs, 2, 1.5); len(f) != 1 || f[0] != "BenchmarkHotPaths/manifest" {
		t.Errorf("doubled allocations = %v", f)
	}
	if f := compare(io.Discard, map[string]*result{}, slow, 2, 1.5); len(f) != 0 {
		t.Errorf("no baseline = %v", f)
	}
}
