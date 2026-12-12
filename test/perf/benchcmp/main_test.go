// SPDX-License-Identifier: Apache-2.0

package main

import (
	"io"
	"path/filepath"
	"regexp"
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

func TestCompareWithoutAllocs(t *testing.T) {
	noAllocs := regexp.MustCompile(`\s+\d+ B/op\s+\d+ allocs/op`)
	base := mustParse(t, noAllocs.ReplaceAllString(baseOut, ""))
	if len(base["BenchmarkHotPaths/manifest"].allocs) != 0 {
		t.Fatal("allocations parsed from lines without them")
	}
	if f := compare(io.Discard, base, mustParse(t, baseOut), 2, 1.5); len(f) != 0 {
		t.Errorf("base without allocations = %v, want no regression", f)
	}
	if f := compare(io.Discard, mustParse(t, baseOut), base, 2, 1.5); len(f) != 0 {
		t.Errorf("head without allocations = %v, want no regression", f)
	}
	slow := mustParse(t, noAllocs.ReplaceAllString(strings.ReplaceAll(baseOut, "400000 ns/op", "900000 ns/op"), ""))
	if f := compare(io.Discard, base, slow, 2, 1.5); len(f) != 1 {
		t.Errorf("2.25x slower without allocations = %v", f)
	}
}

func TestLoad(t *testing.T) {
	for _, tc := range []struct {
		name, in string
		n        int
		wantErr  bool
	}{
		{"results", baseOut, 2, false},
		{"empty", "", 0, false},
		{"blank", "\n\n", 0, false},
		{"failed run", "# github.com/example-org/example-repo/internal/app\nundefined: newFixture\nFAIL\n", 0, true},
		{"no benchmarks matched", "goos: linux\nPASS\nok  \texample-org/example-repo\t0.01s\n", 0, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			r, err := loadFrom(strings.NewReader(tc.in), "base.txt")
			if (err != nil) != tc.wantErr || len(r) != tc.n {
				t.Errorf("loadFrom = %d benchmarks, %v; want %d, error %v", len(r), err, tc.n, tc.wantErr)
			}
		})
	}
	r, err := load(filepath.Join(t.TempDir(), "missing.txt"))
	if err != nil || len(r) != 0 {
		t.Errorf("missing file = %v, %v", r, err)
	}
}
