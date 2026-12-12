// SPDX-License-Identifier: Apache-2.0

// Command benchcmp compares two `go test -bench` outputs, a base and a head run on the same machine, and fails on
// a large regression (docs/performance.md). For each benchmark it takes the median over the runs (-count) and
// fails when the head is more than -time times slower than the base, or allocates more than -allocs times as
// often (when both runs report allocations). Benchmarks missing from the base (new ones, or a missing or empty
// base file, for a target branch without benchmarks) are reported and pass; a base file with output but no
// benchmark results is a failed run, and an error.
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

// load parses a benchmark output file. A missing or empty file has no benchmarks; a file with output but no
// benchmark lines is an error, since that is a failed or broken run and not a run without benchmarks.
func load(path string) (map[string]*result, error) {
	f, err := os.Open(path) //nolint:gosec // G304: the caller names the files to compare.
	if os.IsNotExist(err) {
		return map[string]*result{}, nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	return loadFrom(f, path)
}

func loadFrom(r io.Reader, name string) (map[string]*result, error) {
	var text strings.Builder
	res, err := parse(io.TeeReader(r, &text))
	if err == nil && len(res) == 0 && strings.TrimSpace(text.String()) != "" {
		err = fmt.Errorf("%s has output but no benchmark results", name)
	}
	return res, err
}

// count formats a median allocation count, or nothing when the run did not report allocations.
func count(v []float64) string {
	if len(v) == 0 {
		return ""
	}
	return strconv.FormatFloat(median(v), 'f', 0, 64)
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
			_, _ = fmt.Fprintf(w, "| %s | | %.0f | | | %s | no baseline |\n", n, hn, count(h.allocs))
			continue
		}
		bn, ba := median(b.ns), median(b.allocs)
		ratio := hn / bn
		verdict := "ok"
		// Allocations are compared only when both runs report them (-benchmem or b.ReportAllocs), with a few
		// allocations of slack, so a tiny count can grow by one or two without failing.
		allocsUp := len(b.allocs) > 0 && len(h.allocs) > 0 && ha > ba*maxAllocs+5
		if ratio > maxTime || allocsUp {
			verdict = "REGRESSION"
			failed = append(failed, n)
		}
		_, _ = fmt.Fprintf(w, "| %s | %.0f | %.0f | %.2fx | %s | %s | %s |\n", n, bn, hn, ratio, count(b.allocs), count(h.allocs), verdict)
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
