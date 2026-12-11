// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"errors"
	"fmt"
	"regexp"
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
	Name    string `json:"name"`
	Version string `json:"version"`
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
	return out, nil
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
	case "NuGet", "Packagist", "ConanCenter":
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
	case "crates.io", "Pub", "SwiftURL", "Hex":
		return wrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
	case "Go":
		c := wrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
		return func(a, b string) (int, bool) { return c(strings.TrimPrefix(a, "v"), strings.TrimPrefix(b, "v")) }
	case "PyPI":
		return wrap(pep440.Parse, func(a, b pep440.Version) int { return a.Compare(b) })
	case "Maven":
		return wrap(mvn.NewVersion, func(a, b mvn.Version) int { return a.Compare(b) })
	case "RubyGems":
		return wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })
	case "Debian", "Ubuntu":
		return wrap(deb.NewVersion, func(a, b deb.Version) int { return a.Compare(b) })
	case "Alpine":
		return wrap(apk.NewVersion, func(a, b apk.Version) int { return a.Compare(b) })
	case "AlmaLinux", "Rocky Linux", "Red Hat":
		return func(a, b string) (int, bool) { return rpm.NewVersion(a).Compare(rpm.NewVersion(b)), true }
	default: // NuGet, Packagist, ConanCenter, CRAN and others with dotted numeric versions
		return wrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
	}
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
