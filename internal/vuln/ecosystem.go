// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"cmp"
	"errors"
	"fmt"
	"maps"
	"regexp"
	"slices"
	"strings"
	"sync"

	semver "github.com/aquasecurity/go-version/pkg/semver"
	genver "github.com/aquasecurity/go-version/pkg/version"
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

// PURLType tells the gate how to check the packages of one package URL type: the OSV ecosystem whose advisories
// apply, and the names OSV gives them. Each format registers the types of the packages it serves, at init time
// (RegisterPURLType).
type PURLType struct {
	// Type is the package URL type, e.g. "npm".
	Type string
	// Ecosystem is the OSV ecosystem of a type that needs no distribution qualifier, e.g. "PyPI".
	Ecosystem string
	// Release returns the OSV ecosystem of a distribution package, whose advisories are per release, from its
	// package URL's namespace and distro qualifier, e.g. "Debian:12". It is set instead of Ecosystem.
	Release func(namespace, distro string) (string, error)
	// NamespaceSep joins a package URL's namespace and name into the name OSV gives the package, e.g. ":" for
	// Maven's group and artifact. Empty means OSV names the package by its name alone.
	NamespaceSep string
}

var (
	purlMu sync.RWMutex
	// purlTypes holds the registered types. Hex has no format; its package URLs come from SBOMs and generic
	// repositories.
	purlTypes = map[string]PURLType{"hex": {Type: "hex", Ecosystem: "Hex"}}
)

// RegisterPURLType adds a package URL type. It panics on duplicates, which are programming errors.
func RegisterPURLType(t PURLType) {
	purlMu.Lock()
	defer purlMu.Unlock()
	if _, dup := purlTypes[t.Type]; dup {
		panic("package URL type registered twice: " + t.Type)
	}
	purlTypes[t.Type] = t
}

func purlType(typ string) (PURLType, bool) {
	purlMu.RLock()
	defer purlMu.RUnlock()
	t, ok := purlTypes[typ]
	return t, ok
}

// distroType reports whether typ is the package URL type of distribution packages, whose advisories are per
// release.
func distroType(typ string) bool {
	t, ok := purlType(typ)
	return ok && t.Release != nil
}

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
	t, ok := purlType(p.Type)
	if !ok {
		return Package{}, fmt.Errorf("%w %q", ErrUnsupported, p.Type)
	}
	name := p.Name
	if p.Namespace != "" && t.NamespaceSep != "" {
		name = p.Namespace + t.NamespaceSep + p.Name
	}
	out.Ecosystem = t.Ecosystem
	if t.Release != nil {
		if out.Ecosystem, err = t.Release(p.Namespace, p.Qualifiers.Map()["distro"]); err != nil {
			return Package{}, err
		}
	}
	out.Name = NormalizeName(out.Ecosystem, name)
	if t.Release != nil {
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

// Comparer compares two versions of one ecosystem: negative if a sorts before b, zero if they are equal, positive
// after. ok is false if either version cannot be parsed.
type Comparer func(a, b string) (c int, ok bool)

// Ecosystem tells the gate how one OSV ecosystem orders its versions, and whether its advisories are imported by
// default. Each format registers the ecosystems of the packages it serves, at init time (RegisterEcosystem), next
// to their package URL types.
type Ecosystem struct {
	// Name is the OSV ecosystem without a release, e.g. "npm" or "Debian" (advisories for "Debian:12" use it).
	Name string
	// Compare orders two versions as the ecosystem does.
	Compare Comparer
	// Prerelease reports whether a version (without build metadata after "+") is a pre-release, development or
	// SNAPSHOT version in the ecosystem's scheme. Nil means none is.
	Prerelease func(version string) bool
	// Feed puts the ecosystem's OSV export in the default feeds (vulnerabilities.osv.feeds). Ecosystems that only
	// order versions, for cleanup (conda, Terraform), have no OSV export.
	Feed bool
	// FeedPriority orders the default feeds, lowest first; ties go alphabetically. Refreshes take the feeds in
	// this order: the most used language ecosystems first, the large distribution exports last.
	FeedPriority int
	// OwnSemverRanges makes the ecosystem's SEMVER ranges use Compare. Other ecosystems' SEMVER ranges use plain
	// Semantic Versioning 2.0 (SemVer), whatever their own ordering.
	OwnSemverRanges bool
}

// Order is the ecosystem's version order.
func (e Ecosystem) Order() VersionOrder {
	return VersionOrder{Compare: e.Compare, Prerelease: e.Prerelease}
}

// VersionOrder orders the versions of one scheme and tells pre-releases.
type VersionOrder struct {
	Compare Comparer
	// Prerelease reports whether a version without build metadata is a pre-release. Nil means none is.
	Prerelease func(version string) bool
}

// IsPrerelease reports whether version is a pre-release in the order's scheme. Build metadata and PEP 440 local
// versions (after "+") do not count.
func (o VersionOrder) IsPrerelease(version string) bool {
	v, _, _ := strings.Cut(version, "+")
	return o.Prerelease != nil && o.Prerelease(v)
}

var (
	ecoMu sync.RWMutex
	// ecosystems holds the registered ecosystems by name. Hex has no format; its package URLs come from SBOMs and
	// generic repositories.
	ecosystems = map[string]Ecosystem{
		"Hex": {Name: "Hex", Compare: SemVer, Prerelease: SemVerPrerelease, Feed: true, FeedPriority: 130},
	}
	// versionOrders holds the version orders of package URL types the gate cannot place, by type.
	versionOrders = map[string]VersionOrder{}
)

// RegisterVersionOrder names how versions of a package URL type order when the gate cannot place them in an OSV
// ecosystem: types OSV has no ecosystem for (pkg:conda, pkg:terraform), and distribution packages without a release
// (pkg:deb without a distro qualifier). Cleanup ranks versions with it. It panics on duplicates and on an order
// without a comparer, which are programming errors.
func RegisterVersionOrder(purlType string, o VersionOrder) {
	ecoMu.Lock()
	defer ecoMu.Unlock()
	if purlType == "" || o.Compare == nil {
		panic("version order registered without a type or comparer: " + purlType)
	}
	if _, dup := versionOrders[purlType]; dup {
		panic("version order registered twice: " + purlType)
	}
	versionOrders[purlType] = o
}

// LookupVersionOrder returns the version order registered for a package URL type (RegisterVersionOrder).
func LookupVersionOrder(purlType string) (VersionOrder, bool) {
	ecoMu.RLock()
	defer ecoMu.RUnlock()
	o, ok := versionOrders[purlType]
	return o, ok
}

// EcosystemOrder returns the version order of an OSV ecosystem, with or without a release. Unregistered
// ecosystems order as dotted numeric versions, with pre-releases named in words.
func EcosystemOrder(ecosystem string) VersionOrder {
	if e, ok := LookupEcosystem(ecosystem); ok {
		return e.Order()
	}
	return VersionOrder{Compare: Dotted, Prerelease: WordPrerelease}
}

// RegisterEcosystem adds an ecosystem. It panics on duplicates and on an ecosystem without a comparer, which are
// programming errors.
func RegisterEcosystem(e Ecosystem) {
	ecoMu.Lock()
	defer ecoMu.Unlock()
	if e.Name == "" || e.Compare == nil || strings.Contains(e.Name, ":") {
		panic("ecosystem registered without a name or comparer, or with a release: " + e.Name)
	}
	if _, dup := ecosystems[e.Name]; dup {
		panic("ecosystem registered twice: " + e.Name)
	}
	ecosystems[e.Name] = e
}

// LookupEcosystem returns the registered ecosystem of an OSV ecosystem name, with or without a release
// ("Debian:12").
func LookupEcosystem(name string) (Ecosystem, bool) {
	ecoMu.RLock()
	defer ecoMu.RUnlock()
	e, ok := ecosystems[baseEcosystem(name)]
	return e, ok
}

// DefaultFeeds returns the OSV ecosystems of the package formats Stashyard serves: the registered ecosystems with
// Feed set, by FeedPriority.
func DefaultFeeds() []string {
	ecoMu.RLock()
	defer ecoMu.RUnlock()
	var feeds []Ecosystem
	for _, e := range ecosystems {
		if e.Feed {
			feeds = append(feeds, e)
		}
	}
	slices.SortFunc(feeds, func(a, b Ecosystem) int {
		return cmp.Or(cmp.Compare(a.FeedPriority, b.FeedPriority), strings.Compare(a.Name, b.Name))
	})
	out := make([]string, len(feeds))
	for i, e := range feeds {
		out[i] = e.Name
	}
	return out
}

// RegisteredEcosystems returns the names of the registered ecosystems, in alphabetical order.
func RegisteredEcosystems() []string {
	ecoMu.RLock()
	defer ecoMu.RUnlock()
	return slices.Sorted(maps.Keys(ecosystems))
}

// comparerFor returns the comparer of an ecosystem. Unregistered ecosystems compare as dotted numeric versions.
func comparerFor(ecosystem string) Comparer { return EcosystemOrder(ecosystem).Compare }

// Wrap makes a Comparer from a version parser and a comparison of parsed versions.
func Wrap[V any](parse func(string) (V, error), cmp func(a, b V) int) Comparer {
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

var (
	// SemVer orders Semantic Versioning 2.0 versions (crates.io, Pub, Hex and OSV's SEMVER ranges).
	SemVer = Wrap(semver.Parse, func(a, b semver.Version) int { return a.Compare(b) })
	// Dotted orders dotted numeric versions with optional suffixes (NuGet, ConanCenter); unregistered ecosystems
	// use it.
	Dotted = Wrap(genver.Parse, func(a, b genver.Version) int { return a.Compare(b) })
)

// CompareVersions compares versions a and b in an ecosystem's ordering (the Ecosystem ParsePURL reports). ok is
// false if either version cannot be parsed.
func CompareVersions(ecosystem, a, b string) (c int, ok bool) { return comparerFor(ecosystem)(a, b) }

var (
	preSemver = regexp.MustCompile(`^v?[0-9]+(\.[0-9]+)*-`)
	prePEP440 = regexp.MustCompile(`(?i)([0-9]|[._-])(a|b|c|rc|alpha|beta|pre|preview|dev)[0-9]*($|[._+-])`)
	preOther  = regexp.MustCompile(`(?i)snapshot|alpha|beta|preview|nightly|(^|[^a-z])(rc|pre|dev)([^a-z]|$)`)
)

// SemVerPrerelease reports whether a semantic version (with or without a "v") has a pre-release part: 1.0.0-rc.1.
func SemVerPrerelease(v string) bool { return preSemver.MatchString(v) }

// PEP440Prerelease reports whether a PEP 440 version (PyPI, conda) is a pre-release or development release.
func PEP440Prerelease(v string) bool { return prePEP440.MatchString(v) }

// WordPrerelease reports whether a version names a pre-release in words (snapshot, alpha, rc, dev and the like).
// A "-" alone means nothing (ConanCenter's 1.2.3-1 is a revision). Unregistered ecosystems use it.
func WordPrerelease(v string) bool { return preOther.MatchString(v) }

// IsPrerelease reports whether version is a pre-release, development or SNAPSHOT version in the ecosystem's
// scheme.
func IsPrerelease(ecosystem, version string) bool {
	return EcosystemOrder(ecosystem).IsPrerelease(version)
}
