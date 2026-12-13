// SPDX-License-Identifier: Apache-2.0

package all_test

// This file is a frozen copy of the version orderings and default feeds as internal/vuln held them centrally,
// before each format registered its own (requirements §4). The registration tests compare the formats' orderings
// with it, so moving them changed no behavior. Do not change it to make a test pass.

import (
	"errors"
	"math"
	"regexp"
	"strconv"
	"strings"

	gem "github.com/aquasecurity/go-gem-version"
	npm "github.com/aquasecurity/go-npm-version/pkg"
	pep440 "github.com/aquasecurity/go-pep440-version"
	semver "github.com/aquasecurity/go-version/pkg/semver"
	genver "github.com/aquasecurity/go-version/pkg/version"
	apk "github.com/knqyf263/go-apk-version"
	deb "github.com/knqyf263/go-deb-version"
	rpm "github.com/knqyf263/go-rpm-version"
	mvn "github.com/masahiro331/go-mvn-version"
)

// legacyFallbackEcosystems is internal/cleanup's fallbackEcosystems as it was: the ecosystem whose ordering
// versions of a package URL type the gate cannot place followed.
var legacyFallbackEcosystems = map[string]string{"deb": "Debian", "apk": "Alpine", "rpm": "Red Hat", "conda": "conda",
	"terraform": "Terraform", "cocoapods": "RubyGems", "ansible": "crates.io", "vagrant": "RubyGems"}

// legacyDefaultFeeds is vuln.DefaultFeeds as it was.
var legacyDefaultFeeds = []string{
	"npm", "PyPI", "Maven", "Go", "crates.io", "NuGet", "RubyGems", "Packagist", "Pub", "SwiftURL", "CRAN",
	"ConanCenter", "Hex", "Debian", "Ubuntu", "Alpine", "AlmaLinux", "Rocky Linux",
}

// legacyBaseEcosystem strips the release from OS ecosystems: "Debian:12" -> "Debian".
func legacyBaseEcosystem(eco string) string {
	b, _, _ := strings.Cut(eco, ":")
	return b
}

// legacyComparer compares two versions of one ecosystem. ok is false if either cannot be parsed.
type legacyComparer func(a, b string) (c int, ok bool)

func legacyComparerFor(ecosystem string) legacyComparer {
	switch legacyBaseEcosystem(ecosystem) {
	case "npm":
		return legacyWrap(npm.NewVersion, func(a, b npm.Version) int { return a.Compare(b) })
	case "crates.io", "Pub", "SwiftURL", "Hex", "Terraform":
		return legacyWrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
	case "Go":
		c := legacyWrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
		return func(a, b string) (int, bool) { return c(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")) }
	case "PyPI":
		return legacyWrap(pep440.Parse, func(a, b pep440.Version) int { return a.Compare(b) })
	case "Maven":
		return legacyMavenComparer(legacyWrap(mvn.NewVersion, func(a, b mvn.Version) int { return a.Compare(b) }))
	case "RubyGems":
		return legacyWrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })
	case "Debian", "Ubuntu":
		return legacyWrap(deb.NewVersion, func(a, b deb.Version) int { return a.Compare(b) })
	case "Alpine":
		return legacyWrap(apk.NewVersion, func(a, b apk.Version) int { return a.Compare(b) })
	case "AlmaLinux", "Rocky Linux", "Red Hat":
		return func(a, b string) (int, bool) { return rpm.NewVersion(a).Compare(rpm.NewVersion(b)), true }
	case "conda":
		return legacyWrap(legacyParseCondaVersion, func(a, b legacyCondaVersion) int { return a.Compare(b) })
	case "Packagist":
		c := legacyWrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
		return func(a, b string) (int, bool) { return c(legacyComposerPatch(a), legacyComposerPatch(b)) }
	case "CRAN":
		return legacyCompareCRAN
	default: // NuGet, ConanCenter and others with dotted numeric versions
		return legacyWrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
	}
}

// legacyCranSep separates the numbers of an R package version.
var legacyCranSep = regexp.MustCompile(`[.-]`)

// legacyCompareCRAN compares R package versions as R does (package_version): numbers separated by "." or "-", compared
// one by one as integers, a version that is a prefix of another sorting lower (1.0 < 1.0-1 < 1.0.2). None is a
// pre-release.
func legacyCompareCRAN(a, b string) (int, bool) {
	parse := func(v string) ([]int, bool) {
		var out []int
		for _, p := range legacyCranSep.Split(v, -1) {
			n, err := strconv.Atoi(p)
			if err != nil || p[0] < '0' || p[0] > '9' {
				return nil, false
			}
			out = append(out, n)
		}
		return out, true
	}
	va, ok := parse(a)
	if !ok {
		return 0, false
	}
	vb, ok := parse(b)
	if !ok {
		return 0, false
	}
	for i := 0; i < len(va) && i < len(vb); i++ {
		if c := legacyCmpInt(va[i], vb[i]); c != 0 {
			return c, true
		}
	}
	return legacyCmpInt(len(va), len(vb)), true
}

var legacyComposerPatchRE = regexp.MustCompile(`(?i)[-.]?(?:p|patch)(\d+)$`)

// legacyComposerPatch turns Composer's patch suffix into an extra numeric component, so 2.4.3-p2 sorts after 2.4.3 (and
// before 2.4.4) instead of as a pre-release.
func legacyComposerPatch(v string) string {
	if loc := legacyComposerPatchRE.FindStringSubmatchIndex(v); loc != nil && loc[0] > 0 {
		return v[:loc[0]] + "." + v[loc[2]:loc[3]]
	}
	return v
}

func legacyWrap[V any](parse func(string) (V, error), cmp func(a, b V) int) legacyComparer {
	return func(a, b string) (int, bool) {
		va, err := parse(a)
		if err != nil {
			return 0, false
		}
		vb, err := parse(b)
		if err != nil {
			return 0, false
		}
		return cmp(va, vb), true
	}
}

// legacyMavenBuildRE matches a timestamped snapshot build as deployed: 1.0-20260101.120000-3.
var legacyMavenBuildRE = regexp.MustCompile(`^(.+)-(\d{8}\.\d{6})-(\d+)$`)

// legacyMavenComparer orders a timestamped snapshot build as its snapshot (1.0-20260101.120000-3 as 1.0-SNAPSHOT, so
// before 1.0), and builds of one snapshot by timestamp and build number, after the snapshot's plain name.
func legacyMavenComparer(c legacyComparer) legacyComparer {
	split := func(v string) (string, string, int) {
		m := legacyMavenBuildRE.FindStringSubmatch(v)
		if m == nil {
			return v, "", 0
		}
		n, err := strconv.Atoi(m[3])
		if err != nil {
			return v, "", 0
		}
		return m[1] + "-SNAPSHOT", m[2], n
	}
	return func(a, b string) (int, bool) {
		ba, ta, na := split(a)
		bb, tb, nb := split(b)
		r, ok := c(ba, bb)
		if !ok || r != 0 {
			return r, ok
		}
		if r := strings.Compare(ta, tb); r != 0 {
			return r, true
		}
		return legacyCmpInt(na, nb), true
	}
}

func legacyCmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// legacyCompareVersions compares versions a and b in an ecosystem's ordering (the Ecosystem ParsePURL reports). ok is
// false if either version cannot be parsed.
func legacyCompareVersions(ecosystem, a, b string) (c int, ok bool) {
	return legacyComparerFor(ecosystem)(a, b)
}

var (
	legacyPreSemver = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*-`)
	legacyPrePEP440 = regexp.MustCompile(`(?i)([0-9]|[._-])(a|b|c|rc|alpha|beta|pre|preview|dev)[0-9]*($|[._+-])`)
	// Maven: SNAPSHOT, qualifiers, and timestamped snapshots as deployed (1.0-20260101.120000-3).
	legacyPreMaven = regexp.MustCompile(`(?i)snapshot|(^|[0-9.-])(alpha|beta|milestone|rc|cr|preview|ea|m[0-9]+)([0-9]*)([.-]|$)|-\d{8}\.\d{6}-\d+$`)
	// Composer stability suffixes (patch releases such as -p1 are handled before this).
	legacyPrePackagist = regexp.MustCompile(`(?i)[-.]?(alpha|beta|a|b|rc|dev)\d*$|^dev-|-dev$`)
	legacyPreAlpine    = regexp.MustCompile(`_(alpha|beta|pre|rc)[0-9]*`)
	legacyPreOther     = regexp.MustCompile(`(?i)snapshot|alpha|beta|preview|nightly|(^|[^a-z])(rc|pre|dev)([^a-z]|$)`)
	legacyHasLetter    = regexp.MustCompile(`[a-zA-Z]`)
)

// legacyIsPrerelease reports whether version is a pre-release, development or SNAPSHOT version in the ecosystem's
// scheme.
func legacyIsPrerelease(ecosystem, version string) bool {
	v, _, _ := strings.Cut(version, "+") // build metadata and PEP 440 local versions do not count
	switch legacyBaseEcosystem(ecosystem) {
	case "npm", "crates.io", "Pub", "SwiftURL", "Hex", "Go", "NuGet", "Terraform":
		return legacyPreSemver.MatchString(v)
	case "PyPI", "conda":
		return legacyPrePEP440.MatchString(v)
	case "Maven":
		return legacyPreMaven.MatchString(v)
	case "RubyGems":
		return legacyHasLetter.MatchString(v)
	case "Debian", "Ubuntu", "AlmaLinux", "Rocky Linux", "Red Hat":
		return strings.Contains(v, "~")
	case "Alpine":
		return legacyPreAlpine.MatchString(v)
	case "Packagist":
		// 2.4.3-p2 is a patch release, not a pre-release.
		return legacyPrePackagist.MatchString(legacyComposerPatch(v))
	case "CRAN":
		// CRAN versions are numeric; 1.2-3 is a release.
		return false
	default:
		// A "-" alone means nothing here (ConanCenter 1.2.3-1 is a revision), so only words count.
		return legacyPreOther.MatchString(v)
	}
}

// legacyCondaVersion is a version in conda's VersionOrder: an epoch, the version's components and a local version, each
// component a list of numbers and strings.
type legacyCondaVersion struct {
	main, local [][]legacyCondaPart
}

// legacyCondaPart is a number, a string, or +infinity ("post").
type legacyCondaPart struct {
	num float64
	str string
	isS bool
}

var (
	legacyCondaVersionRE = regexp.MustCompile(`^[a-z0-9_.+!*-]+$`)
	legacyCondaSplitRE   = regexp.MustCompile(`[0-9]+|[*]+|[^0-9*]+`)
)

// legacyParseCondaVersion parses a version as conda's VersionOrder does: lower case, an optional epoch before "!", a
// local version after "+", "-" read as "_" (unless the version has "_"), components split on "." and "_", each
// into runs of digits and letters. "post" sorts after everything and "dev" before every other string; a trailing
// "_" sorts before letters (1.1dev1 < 1.1_ < 1.1a1).
func legacyParseCondaVersion(s string) (legacyCondaVersion, error) {
	s = strings.ToLower(strings.TrimSpace(s))
	if s == "" || !legacyCondaVersionRE.MatchString(s) {
		return legacyCondaVersion{}, errors.New("invalid conda version")
	}
	epoch := "0"
	if e, rest, ok := strings.Cut(s, "!"); ok {
		if _, err := strconv.ParseUint(e, 10, 32); err != nil || strings.Contains(rest, "!") {
			return legacyCondaVersion{}, errors.New("invalid conda epoch")
		}
		epoch, s = e, rest
	}
	main, local, _ := strings.Cut(s, "+")
	if strings.Contains(local, "+") {
		return legacyCondaVersion{}, errors.New("invalid conda local version")
	}
	split := func(v string) ([][]legacyCondaPart, error) {
		if v == "" {
			return nil, nil
		}
		if strings.Contains(v, "-") && !strings.Contains(v, "_") {
			v = strings.ReplaceAll(v, "-", "_")
		}
		// A trailing underscore (openssl-like 1.1_) stays a string of the last component.
		v, trailing := strings.CutSuffix(v, "_")
		var out [][]legacyCondaPart
		for _, comp := range strings.FieldsFunc(v, func(r rune) bool { return r == '.' || r == '_' }) {
			var c []legacyCondaPart
			for _, run := range legacyCondaSplitRE.FindAllString(comp, -1) {
				switch {
				case run[0] >= '0' && run[0] <= '9':
					n, err := strconv.ParseFloat(run, 64)
					if err != nil {
						return nil, err
					}
					c = append(c, legacyCondaPart{num: n})
				case run == "post":
					c = append(c, legacyCondaPart{num: math.Inf(1)})
				case run == "dev":
					c = append(c, legacyCondaPart{str: "DEV", isS: true}) // before every other (lower-case) string
				default:
					c = append(c, legacyCondaPart{str: run, isS: true})
				}
			}
			if len(c) == 0 {
				return nil, errors.New("invalid conda version component")
			}
			if c[0].isS { // components start with a number, to keep numbers and strings in phase
				c = append([]legacyCondaPart{{}}, c...)
			}
			out = append(out, c)
		}
		if trailing && len(out) > 0 {
			out[len(out)-1] = append(out[len(out)-1], legacyCondaPart{str: "_", isS: true})
		}
		return out, nil
	}
	m, err := split(main)
	if err != nil || len(m) == 0 {
		return legacyCondaVersion{}, errors.New("invalid conda version")
	}
	e, _ := strconv.ParseFloat(epoch, 64)
	l, err := split(local)
	if err != nil {
		return legacyCondaVersion{}, err
	}
	return legacyCondaVersion{main: append([][]legacyCondaPart{{{num: e}}}, m...), local: l}, nil
}

func legacyCompareCondaParts(a, b [][]legacyCondaPart) int {
	for i := 0; i < max(len(a), len(b)); i++ {
		var x, y []legacyCondaPart
		if i < len(a) {
			x = a[i]
		}
		if i < len(b) {
			y = b[i]
		}
		for j := 0; j < max(len(x), len(y)); j++ {
			var p, q legacyCondaPart // missing parts are 0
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
func (v legacyCondaVersion) Compare(o legacyCondaVersion) int {
	if c := legacyCompareCondaParts(v.main, o.main); c != 0 {
		return c
	}
	return legacyCompareCondaParts(v.local, o.local)
}
