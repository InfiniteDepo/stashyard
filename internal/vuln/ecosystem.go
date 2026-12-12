// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"errors"
	"fmt"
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
	"github.com/package-url/packageurl-go"
)

// ErrUnsupported means a package URL names an ecosystem the gate has no advisories for.
var ErrUnsupported = errors.New("unsupported package type")

// Package identifies a package version in OSV terms.
type Package struct {
	// PURL is the canonical package URL, e.g. pkg:npm/lodash@4.17.20.
	PURL string `json:"purl"`
	// Ecosystem is the OSV ecosystem, e.g. "npm", "PyPI", "Debian:12", "Alpine:v3.20".
	Ecosystem string `json:"ecosystem"`
	// Name is the package name as OSV spells it, normalized (see NormalizeName).
	Name string `json:"name"`
	// Source is the source package a distribution package was built from, if the package URL names one (its
	// upstream qualifier) and it differs from Name or has a version of its own. Debian, Ubuntu and Alpine
	// advisories name source packages.
	Source string `json:"source,omitempty"`
	// SourceVersion is the source package's version when it differs from the binary's (upstream=name@version):
	// advisories found by Source are matched against it.
	SourceVersion string `json:"sourceVersion,omitempty"`
	Version       string `json:"version"`
}

// Display is "name@version" for messages.
func (p Package) Display() string { return p.Name + "@" + p.Version }

// purlTypes maps package URL types to OSV ecosystems that need no distribution qualifier.
var purlTypes = map[string]string{
	"npm":      "npm",
	"pypi":     "PyPI",
	"maven":    "Maven",
	"gem":      "RubyGems",
	"golang":   "Go",
	"nuget":    "NuGet",
	"cargo":    "crates.io",
	"composer": "Packagist",
	"conan":    "ConanCenter",
	"pub":      "Pub",
	"swift":    "SwiftURL",
	"cran":     "CRAN",
	"hex":      "Hex",
}

var debianCodenames = map[string]string{
	"buster": "10", "bullseye": "11", "bookworm": "12", "trixie": "13", "forky": "14",
}

var distroVersionRE = regexp.MustCompile(`(\d+(?:\.\d+)?)`)

// ParsePURL turns a package URL into a Package. Distribution packages (deb, apk, rpm) need a distro qualifier
// naming the release, e.g. pkg:deb/debian/openssl@3.0.15-1?distro=debian-12.
func ParsePURL(s string) (Package, error) {
	p, err := packageurl.FromString(s)
	if err != nil {
		return Package{}, fmt.Errorf("invalid package URL %q: %w", s, err)
	}
	if p.Version == "" {
		return Package{}, fmt.Errorf("package URL %q has no version", s)
	}
	out := Package{PURL: p.ToString(), Version: p.Version}
	if epoch := p.Qualifiers.Map()["epoch"]; p.Type == "rpm" && epoch != "" && epoch != "0" && !strings.Contains(p.Version, ":") {
		out.Version = epoch + ":" + p.Version // OSV writes RPM versions with their epoch, e.g. 1:3.0.7-24.el9
	}
	name := p.Name
	if p.Namespace != "" {
		switch p.Type {
		case "maven":
			name = p.Namespace + ":" + p.Name
		case "npm", "golang", "composer", "swift":
			name = p.Namespace + "/" + p.Name
		}
	}
	distro := p.Qualifiers.Map()["distro"]
	if eco, ok := purlTypes[p.Type]; ok {
		out.Ecosystem = eco
	} else {
		switch p.Type {
		case "deb":
			out.Ecosystem, err = debEcosystem(p.Namespace, distro)
		case "apk":
			out.Ecosystem, err = apkEcosystem(p.Namespace, distro)
		case "rpm":
			out.Ecosystem, err = rpmEcosystem(p.Namespace, distro)
		default:
			err = fmt.Errorf("%w %q", ErrUnsupported, p.Type)
		}
		if err != nil {
			return Package{}, err
		}
	}
	out.Name = NormalizeName(out.Ecosystem, name)
	if distroTypes[p.Type] {
		src, srcVer, _ := strings.Cut(p.Qualifiers.Map()["upstream"], "@")
		if src = sourceName(p.Type, src); src != "" && (src != out.Name || srcVer != "") {
			out.Source, out.SourceVersion = NormalizeName(out.Ecosystem, src), srcVer
		}
	}
	return out, nil
}

// sourceName is the source package name an upstream qualifier names (before any "@<version>"): as written for
// deb and apk (Debian's Source field, Alpine's origin), and also as a source RPM file name for rpm
// (openssl-3.0.7-27.el9.src.rpm), as other tools write it.
func sourceName(typ, upstream string) string {
	if typ == "rpm" {
		for _, ext := range []string{".src.rpm", ".nosrc.rpm"} {
			if base, ok := strings.CutSuffix(upstream, ext); ok {
				// <name>-<version>-<release>: the name may contain dashes, the version and release do not.
				if i := strings.LastIndex(base, "-"); i > 0 {
					if j := strings.LastIndex(base[:i], "-"); j > 0 {
						return base[:j]
					}
				}
				return ""
			}
		}
	}
	return upstream
}

// matchNames are the package names whose advisories apply to pkg. Debian, Ubuntu and Alpine advisories name the
// source package (a binary package without one is its own source). Rocky Linux advisories name source packages in
// older records and binary packages in newer ones, and AlmaLinux advisories binary packages, all with the
// versions the source and binaries share, so RPM packages match on both.
func (p Package) matchNames() []string {
	switch baseEcosystem(p.Ecosystem) {
	case "Debian", "Ubuntu", "Alpine":
		if p.Source != "" {
			return []string{p.Source}
		}
	case "AlmaLinux", "Rocky Linux", "Red Hat":
		if p.Source != "" && p.Source != p.Name {
			return []string{p.Name, p.Source}
		}
	}
	return []string{p.Name}
}

func debEcosystem(ns, distro string) (string, error) {
	d := strings.TrimPrefix(strings.TrimPrefix(distro, "debian-"), "ubuntu-")
	switch ns {
	case "debian":
		if v, ok := debianCodenames[d]; ok {
			d = v
		}
		if m := distroVersionRE.FindString(d); m != "" {
			return "Debian:" + strings.Split(m, ".")[0], nil
		}
	case "ubuntu":
		if m := distroVersionRE.FindString(d); m != "" && strings.Contains(m, ".") {
			return "Ubuntu:" + m, nil
		}
	default:
		return "", fmt.Errorf("%w: deb namespace %q (debian and ubuntu are supported)", ErrUnsupported, ns)
	}
	return "", fmt.Errorf("%w: pkg:deb needs a distro qualifier with the release, e.g. distro=debian-12", ErrUnsupported)
}

func apkEcosystem(ns, distro string) (string, error) {
	if ns != "alpine" {
		return "", fmt.Errorf("%w: apk namespace %q (alpine is supported)", ErrUnsupported, ns)
	}
	d := strings.TrimPrefix(strings.TrimPrefix(distro, "alpine-"), "v")
	parts := strings.Split(d, ".")
	if len(parts) < 2 || parts[0] == "" || parts[1] == "" {
		return "", fmt.Errorf("%w: pkg:apk needs a distro qualifier with the release, e.g. distro=3.20.3", ErrUnsupported)
	}
	return "Alpine:v" + parts[0] + "." + parts[1], nil
}

func rpmEcosystem(ns, distro string) (string, error) {
	names := map[string]string{"almalinux": "AlmaLinux", "rocky": "Rocky Linux", "rocky-linux": "Rocky Linux"}
	eco, ok := names[ns]
	if !ok {
		return "", fmt.Errorf("%w: rpm namespace %q (almalinux and rocky are supported)", ErrUnsupported, ns)
	}
	m := distroVersionRE.FindString(distro)
	if m == "" {
		return "", fmt.Errorf("%w: pkg:rpm needs a distro qualifier with the release, e.g. distro=almalinux-9", ErrUnsupported)
	}
	return eco + ":" + strings.Split(m, ".")[0], nil
}

var pypiSep = regexp.MustCompile(`[-_.]+`)

// NormalizeName makes package names comparable within an ecosystem: PyPI names per PEP 503, and lower case where
// the ecosystem is case-insensitive.
func NormalizeName(ecosystem, name string) string {
	switch baseEcosystem(ecosystem) {
	case "PyPI":
		return pypiSep.ReplaceAllString(strings.ToLower(name), "-")
	case "NuGet", "Packagist", "ConanCenter", "Go", "SwiftURL":
		// Go module paths are case-sensitive, but package URLs lower-case the golang namespace
		// (github.com/BurntSushi/toml becomes github.com/burntsushi/toml), so both sides are compared in lower case.
		// SwiftURL names are repository URLs (github.com/ReactiveX/RxSwift), which Swift package URLs lower-case.
		return strings.ToLower(name)
	}
	return name
}

// baseEcosystem strips the release from OS ecosystems: "Debian:12" -> "Debian".
func baseEcosystem(eco string) string {
	b, _, _ := strings.Cut(eco, ":")
	return b
}

// comparer compares two versions of one ecosystem. ok is false if either cannot be parsed.
type comparer func(a, b string) (c int, ok bool)

func comparerFor(ecosystem string) comparer {
	switch baseEcosystem(ecosystem) {
	case "npm":
		return wrap(npm.NewVersion, func(a, b npm.Version) int { return a.Compare(b) })
	case "crates.io", "Pub", "SwiftURL", "Hex", "Terraform":
		return wrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
	case "Go":
		c := wrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
		return func(a, b string) (int, bool) { return c(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")) }
	case "PyPI":
		return wrap(pep440.Parse, func(a, b pep440.Version) int { return a.Compare(b) })
	case "Maven":
		return mavenComparer(wrap(mvn.NewVersion, func(a, b mvn.Version) int { return a.Compare(b) }))
	case "RubyGems":
		return wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })
	case "Debian", "Ubuntu":
		return wrap(deb.NewVersion, func(a, b deb.Version) int { return a.Compare(b) })
	case "Alpine":
		return wrap(apk.NewVersion, func(a, b apk.Version) int { return a.Compare(b) })
	case "AlmaLinux", "Rocky Linux", "Red Hat":
		return func(a, b string) (int, bool) { return rpm.NewVersion(a).Compare(rpm.NewVersion(b)), true }
	case "conda":
		return wrap(parseCondaVersion, func(a, b condaVersion) int { return a.Compare(b) })
	case "Packagist":
		c := wrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
		return func(a, b string) (int, bool) { return c(composerPatch(a), composerPatch(b)) }
	case "CRAN":
		return compareCRAN
	default: // NuGet, ConanCenter and others with dotted numeric versions
		return wrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
	}
}

// cranSep separates the numbers of an R package version.
var cranSep = regexp.MustCompile(`[.-]`)

// compareCRAN compares R package versions as R does (package_version): numbers separated by "." or "-", compared
// one by one as integers, a version that is a prefix of another sorting lower (1.0 < 1.0-1 < 1.0.2). None is a
// pre-release.
func compareCRAN(a, b string) (int, bool) {
	parse := func(v string) ([]int, bool) {
		var out []int
		for _, p := range cranSep.Split(v, -1) {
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
		if c := cmpInt(va[i], vb[i]); c != 0 {
			return c, true
		}
	}
	return cmpInt(len(va), len(vb)), true
}

var composerPatchRE = regexp.MustCompile(`(?i)[-.]?(?:p|patch)(\d+)$`)

// composerPatch turns Composer's patch suffix into an extra numeric component, so 2.4.3-p2 sorts after 2.4.3 (and
// before 2.4.4) instead of as a pre-release.
func composerPatch(v string) string {
	if loc := composerPatchRE.FindStringSubmatchIndex(v); loc != nil && loc[0] > 0 {
		return v[:loc[0]] + "." + v[loc[2]:loc[3]]
	}
	return v
}

func wrap[V any](parse func(string) (V, error), cmp func(a, b V) int) comparer {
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

// mavenBuildRE matches a timestamped snapshot build as deployed: 1.0-20260101.120000-3.
var mavenBuildRE = regexp.MustCompile(`^(.+)-(\d{8}\.\d{6})-(\d+)$`)

// mavenComparer orders a timestamped snapshot build as its snapshot (1.0-20260101.120000-3 as 1.0-SNAPSHOT, so
// before 1.0), and builds of one snapshot by timestamp and build number, after the snapshot's plain name.
func mavenComparer(c comparer) comparer {
	split := func(v string) (string, string, int) {
		m := mavenBuildRE.FindStringSubmatch(v)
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
		return cmpInt(na, nb), true
	}
}

func cmpInt(a, b int) int {
	switch {
	case a < b:
		return -1
	case a > b:
		return 1
	}
	return 0
}

// CompareVersions compares versions a and b in an ecosystem's ordering (the Ecosystem ParsePURL reports). ok is
// false if either version cannot be parsed.
func CompareVersions(ecosystem, a, b string) (c int, ok bool) { return comparerFor(ecosystem)(a, b) }

var (
	preSemver = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*-`)
	prePEP440 = regexp.MustCompile(`(?i)([0-9]|[._-])(a|b|c|rc|alpha|beta|pre|preview|dev)[0-9]*($|[._+-])`)
	// Maven: SNAPSHOT, qualifiers, and timestamped snapshots as deployed (1.0-20260101.120000-3).
	preMaven = regexp.MustCompile(`(?i)snapshot|(^|[0-9.-])(alpha|beta|milestone|rc|cr|preview|ea|m[0-9]+)([0-9]*)([.-]|$)|-\d{8}\.\d{6}-\d+$`)
	// Composer stability suffixes (patch releases such as -p1 are handled before this).
	prePackagist = regexp.MustCompile(`(?i)[-.]?(alpha|beta|a|b|rc|dev)\d*$|^dev-|-dev$`)
	preAlpine    = regexp.MustCompile(`_(alpha|beta|pre|rc)[0-9]*`)
	preOther     = regexp.MustCompile(`(?i)snapshot|alpha|beta|preview|nightly|(^|[^a-z])(rc|pre|dev)([^a-z]|$)`)
	hasLetter    = regexp.MustCompile(`[a-zA-Z]`)
)

// IsPrerelease reports whether version is a pre-release, development or SNAPSHOT version in the ecosystem's
// scheme.
func IsPrerelease(ecosystem, version string) bool {
	v, _, _ := strings.Cut(version, "+") // build metadata and PEP 440 local versions do not count
	switch baseEcosystem(ecosystem) {
	case "npm", "crates.io", "Pub", "SwiftURL", "Hex", "Go", "NuGet", "Terraform":
		return preSemver.MatchString(v)
	case "PyPI", "conda":
		return prePEP440.MatchString(v)
	case "Maven":
		return preMaven.MatchString(v)
	case "RubyGems":
		return hasLetter.MatchString(v)
	case "Debian", "Ubuntu", "AlmaLinux", "Rocky Linux", "Red Hat":
		return strings.Contains(v, "~")
	case "Alpine":
		return preAlpine.MatchString(v)
	case "Packagist":
		// 2.4.3-p2 is a patch release, not a pre-release.
		return prePackagist.MatchString(composerPatch(v))
	case "CRAN":
		// CRAN versions are numeric; 1.2-3 is a release.
		return false
	default:
		// A "-" alone means nothing here (ConanCenter 1.2.3-1 is a revision), so only words count.
		return preOther.MatchString(v)
	}
}
