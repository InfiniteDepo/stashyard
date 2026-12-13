// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"
)

// condaVersion is a version in conda's VersionOrder: an epoch, the version's components and a local version, each
// component a list of numbers and strings.
type condaVersion struct {
	main, local [][]condaPart
}

// condaPart is a number, a string, or +infinity ("post").
type condaPart struct {
	num float64
	str string
	isS bool
}

var (
	condaVersionRE = regexp.MustCompile(`^[a-z0-9_.+!*-]+$`)
	condaSplitRE   = regexp.MustCompile(`[0-9]+|[*]+|[^0-9*]+`)
)

// parseCondaVersion parses a version as conda's VersionOrder does: lower case, an optional epoch before "!", a
// local version after "+", "-" read as "_" (unless the version has "_"), components split on "." and "_", each
// into runs of digits and letters. "post" sorts after everything and "dev" before every other string; a trailing
// "_" sorts before letters (1.1dev1 < 1.1_ < 1.1a1).
func parseCondaVersion(s string) (condaVersion, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || !condaVersionRE.MatchString(s) {
		return condaVersion{}, errors.New("invalid conda version")
	}
	epoch := "0"
	if e, rest, ok := strings.Cut(s, "!"); ok {
		if _, err := strconv.ParseUint(e, 10, 32); err != nil || strings.Contains(rest, "!") {
			return condaVersion{}, errors.New("invalid conda epoch")
		}
		epoch, s = e, rest
	}
	main, local, _ := strings.Cut(s, "+")
	if strings.Contains(local, "+") {
		return condaVersion{}, errors.New("invalid conda local version")
	}
	split := func(v string) ([][]condaPart, error) {
		if v == "" {
			return nil, nil
		}
		if strings.Contains(v, "-") && !strings.Contains(v, "_") {
			v = strings.ReplaceAll(v, "-", "_")
		}
		// A trailing underscore (openssl-like 1.1_) stays a string of the last component.
		v, trailing := strings.CutSuffix(v, "_")
		var out [][]condaPart
		for _, comp := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '_' }) {
			var c []condaPart
			for _, run := range condaSplitRE.FindAllString(comp, -1) {
				switch {
				case run[0] >= '0' && run[0] <= '9':
					n, err := strconv.ParseFloat(run, 64)
					if err != nil {
						return nil, err
					}
					c = append(c, condaPart{num: n})
				case run == "post":
					c = append(c, condaPart{num: math.Inf(1)})
				case run == "dev":
					c = append(c, condaPart{str: "DEV", isS: true}) // before every other (lower-case) string
				default:
					c = append(c, condaPart{str: run, isS: true})
				}
			}
			if len(c) == 0 {
				return nil, errors.New("invalid conda version component")
			}
			if c[0].isS { // components start with a number, to keep numbers and strings in phase
				c = append([]condaPart{{}}, c...)
			}
			out = append(out, c)
		}
		if trailing && len(out) > 0 {
			out[len(out)-1] = append(out[len(out)-1], condaPart{str: "_", isS: true})
		}
		return out, nil
	}
	m, err := split(main)
	if err != nil || len(m) == 0 {
		return condaVersion{}, errors.New("invalid conda version")
	}
	e, _ := strconv.ParseFloat(epoch, 64)
	l, err := split(local)
	if err != nil {
		return condaVersion{}, err
	}
	return condaVersion{main: append([][]condaPart{{{num: e}}}, m...), local: l}, nil
}

func compareCondaParts(a, b [][]condaPart) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y []condaPart
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		for j := 0; j < max(len(x), len(y)); j++ {
			var p, q condaPart // missing parts are 0
			if j < len(x) {
				p = x[j]
			}
			if j < len(y) {
				q = y[j]
			}
			switch {
			case p.isS && q.isS:
				if c := strings.Compare(p.str, q.str); c != 0 {
					return c
				}
			case p.isS: // strings sort before numbers: 1.0a1 < 1.0
				return -1
			case q.isS:
				return 1
			case p.num < q.num:
				return -1
			case p.num > q.num:
				return 1
			}
		}
	}
	return 0
}

// Compare orders two conda versions.
func (v condaVersion) Compare(o condaVersion) int {
	if c := compareCondaParts(v.main, o.main); c != 0 {
		return c
	}
	return compareCondaParts(v.local, o.local)
}
