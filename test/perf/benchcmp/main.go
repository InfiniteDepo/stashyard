// SPDX-License-Identifier: Apache-2.0

// Command benchcmp compares two `go test -bench` outputs, a base and a head run on the same machine, and fails on
// a large regression (docs/performance.md). For each benchmark it takes the median over the runs (-count) and
// fails when the head is more than -time times slower than the base, or allocates more than -allocs times as
// often. Benchmarks missing from the base (new ones, or a base without benchmarks) are reported and pass.
//
//	go run ./test/perf/benchcmp base.txt head.txt
package main

import (
	"bufio"
	"flag"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"
)

// result is the measurements of one benchmark over every run.
type result struct {
	ns, allocs []float64
}

var procSuffix = regexp.MustCompile(`-\d+$`)

// parse reads benchmark lines: "BenchmarkName-8  1000  1234 ns/op  56 B/op  7 allocs/op".
func parse(r io.Reader) (map[string]*result, error) {
	out := map[string]*result{}
	sc := bufio.NewScanner(r)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		if len(f) < 4 || !strings.HasPrefix(f[0], "Benchmark") {
			continue
		}
		name := procSuffix.ReplaceAllString(f[0], "")
		res := out[name]
		if res == nil {
			res = &result{}
			out[name] = res
		}
		for i := 2; i+1 < len(f); i += 2 {
			v, err := strconv.ParseFloat(f[i], 64)
			if err != nil {
				continue
			}
			switch f[i+1] {
			case "ns/op":
				res.ns = append(res.ns, v)
			case "allocs/op":
				res.allocs = append(res.allocs, v)
			}
		}
	}
	return out, sc.Err()
}

func median(v []float64) float64 {
	if len(v) == 0 {
		return 0
	}
	s := slices.Clone(v)
	slices.Sort(s)
	if len(s)%2 == 1 {
		return s[len(s)/2]
	}
	return (s[len(s)/2-1] + s[len(s)/2]) / 2
}

func load(path string) (map[string]*result, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names the files to compare.
	if os.IsNotExist(err) {
		return map[string]*result{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return parse(f)
}

// compare writes a Markdown table to w and returns the regressions.
func compare(w io.Writer, base, head map[string]*result, maxTime, maxAllocs float64) []string {
	names := make([]string, 0, len(head))
	for n := range head {
		names = append(names, n)
	}
	sort.Strings(names)
	var failed []string
	_, _ = fmt.Fprintln(w, "| Benchmark | base ns/op | head ns/op | ratio | base allocs/op | head allocs/op | |")
	_, _ = fmt.Fprintln(w, "|---|---:|---:|---:|---:|---:|---|")
	for _, n := range names {
		h := head[n]
		hn, ha := median(h.ns), median(h.allocs)
		b, ok := base[n]
		if !ok || len(b.ns) == 0 {
			_, _ = fmt.Fprintf(w, "| %s | | %.0f | | | %.0f | no baseline |\n", n, hn, ha)
			continue
		}
		bn, ba := median(b.ns), median(b.allocs)
		ratio := hn / bn
		verdict := "ok"
		// A few allocations of slack, so a tiny count can grow by one or two without failing.
		if ratio > maxTime || ha > ba*maxAllocs+5 {
			verdict = "REGRESSION"
			failed = append(failed, n)
		}
		_, _ = fmt.Fprintf(w, "| %s | %.0f | %.0f | %.2fx | %.0f | %.0f | %s |\n", n, bn, hn, ratio, ba, ha, verdict)
	}
	return failed
}

func main() {
	maxTime := flag.Float64("time", 2, "fail when a benchmark's median time per op grows by more than this factor")
	maxAllocs := flag.Float64("allocs", 1.5, "fail when its median allocations per op grow by more than this factor")
	flag.Usage = func() {
		_, _ = fmt.Fprintln(os.Stderr, "usage: benchcmp [flags] base.txt head.txt")
		flag.PrintDefaults()
	}
	flag.Parse()
	if flag.NArg() != 2 {
		flag.Usage()
		os.Exit(2)
	}
	base, err := load(flag.Arg(0))
	if err == nil {
		var head map[string]*result
		if head, err = load(flag.Arg(1)); err == nil && len(head) == 0 {
			err = fmt.Errorf("no benchmarks in %s", flag.Arg(1))
		}
		if err == nil {
			failed := compare(os.Stdout, base, head, *maxTime, *maxAllocs)
			if len(failed) > 0 {
				_, _ = fmt.Fprintf(os.Stderr, "performance regression in %s (limits: %.1fx time, %.1fx allocations)\n",
					strings.Join(failed, ", "), *maxTime, *maxAllocs)
				os.Exit(1)
			}
			return
		}
	}
	_, _ = fmt.Fprintln(os.Stderr, "benchcmp:", err)
	os.Exit(2)
}
