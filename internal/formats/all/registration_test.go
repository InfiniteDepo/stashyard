// SPDX-License-Identifier: Apache-2.0

package all_test

import (
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/formats/all"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// formatEcosystems is, for each of the 29 formats, the OSV ecosystems whose orderings internal/vuln held for it
// before the formats registered them (ecosystem.go's comparerFor and IsPrerelease, feeds.go's DefaultFeeds).
// Ecosystems with release suffixes are matched without them; listing a few checks that.
var formatEcosystems = map[string][]string{
	"ansible": nil, "cocoapods": nil, "docker": nil, "generic": nil, "gitlfs": nil, "helm": nil, "huggingface": nil,
	"puppet":    nil,
	"chef":      nil,
	"bazel":     nil,
	"vagrant":   nil,
	"apk":       {"Alpine", "Alpine:v3.20"},
	"apt":       {"Debian", "Debian:12", "Ubuntu", "Ubuntu:22.04"},
	"cargo":     {"crates.io"},
	"composer":  {"Packagist"},
	"conan":     {"ConanCenter"},
	"conda":     {"conda"},
	"cran":      {"CRAN"},
	"go":        {"Go"},
	"maven":     {"Maven"},
	"npm":       {"npm"},
	"nuget":     {"NuGet"},
	"hex":       {"Hex"},
	"pub":       {"Pub"},
	"pypi":      {"PyPI"},
	"rpm":       {"AlmaLinux", "AlmaLinux:9", "Rocky Linux", "Rocky Linux:9", "Red Hat"},
	"rubygems":  {"RubyGems"},
	"swift":     {"SwiftURL"},
	"terraform": {"Terraform"},
}

// versions is a corpus of version spellings from every scheme, valid and not, compared pairwise in every
// ecosystem.
var versions = []string{
	"", "0", "1", "1.0", "1.0.0", "1.0.0.0", "v1.0.0", "1.0.1", "1.2.3", "v1.2.3", "1.9", "1.10", "2.0.0", "4.17.20",
	"4.17.21", "6.1.7.3", "1.0.0-alpha", "1.0.0-alpha.1", "1.0.0-beta.2", "1.0.0-rc.1", "v1.0.0-rc.1",
	"1.0.0+build", "1.0.0-rc.1+build", "1.0.0-preview.1", "1.0.0-SNAPSHOT", "1.0.0-dev",
	"0.0.0-20260101120000-abcdef123456", "v0.0.0-20260101120000-abcdef123456",
	"1.0rc1", "1.0a1", "1.0b2", "1.0.dev1", "1.0.post1", "2!1.0", "1.0+local", "1.0_dev", "1.1_", "1.1a1", "1.1dev1",
	"1.0-SNAPSHOT", "1.0-20260101.120000-3", "1.0-20260101.120000-4", "1.0-20260102.000000-1", "2.0-beta9",
	"1.0-M1", "1.0-RC1", "1.0.Final", "1.0-alpha-1", "7.0.0.rc1", "1.0.pre",
	"1:2.3-4", "2.3-4", "1.0~rc1", "1.0-1", "1.0-1ubuntu0.1", "3.0.11-1",
	"1.2.3-r0", "1.2.3_rc1-r0", "1.2.3_p1-r1", "1.0-r1", "3.0.7-24.el9", "1:3.0.7-24.el9",
	"2.4.3", "2.4.3-p2", "2.4.3-patch3", "2.4.4", "dev-main", "1.0-2", "1.0.2", "1.2-3",
	"nightly", "abc", "1.0 beta", "1..0", "-1",
}

// TestOrderingsUnchanged compares each format's registered version ordering, pre-release test and default feeds
// with the frozen copy of the central code they replaced (legacy_test.go), for all 29 formats.
func TestOrderingsUnchanged(t *testing.T) {
	all.Register()
	if got := slices.Sorted(maps.Keys(formatEcosystems)); !slices.Equal(got, formatNames()) {
		t.Fatalf("formats = %v, the table has %v", formatNames(), got)
	}
	extra := map[string][]string{
		// Unregistered ecosystems fall back to dotted versions, as before.
		"(not registered)": {"Bitnami", "no such ecosystem"},
	}
	for _, tables := range []map[string][]string{formatEcosystems, extra} {
		for f, ecos := range tables {
			for _, eco := range ecos {
				t.Run(f+"/"+eco, func(t *testing.T) {
					for _, a := range versions {
						if got, want := vuln.IsPrerelease(eco, a), legacyIsPrerelease(eco, a); got != want {
							t.Errorf("IsPrerelease(%q) = %v, was %v", a, got, want)
						}
						for _, b := range versions {
							c, ok := vuln.CompareVersions(eco, a, b)
							wc, wok := legacyCompareVersions(eco, a, b)
							if ok != wok || (ok && sign(c) != sign(wc)) {
								t.Errorf("CompareVersions(%q, %q) = %d, %v; was %d, %v", a, b, c, ok, wc, wok)
							}
						}
					}
				})
			}
		}
	}
	// Ranges of type SEMVER order versions as plain SemVer 2.0 (crates.io's), except npm's and Go's.
	for _, a := range versions {
		for _, b := range versions {
			c, ok := vuln.SemVer(a, b)
			wc, wok := legacyComparerFor("crates.io")(a, b)
			if ok != wok || sign(c) != sign(wc) {
				t.Errorf("SemVer(%q, %q) = %d, %v; was %d, %v", a, b, c, ok, wc, wok)
			}
		}
	}
	// Refreshes take the feeds in the same order.
	if got := vuln.DefaultFeeds(); !slices.Equal(got, legacyDefaultFeeds) {
		t.Errorf("default feeds = %v, were %v", got, legacyDefaultFeeds)
	}
	// SEMVER ranges used the ecosystem's own ordering for npm and Go only.
	for _, eco := range vuln.RegisteredEcosystems() {
		e, _ := vuln.LookupEcosystem(eco)
		if want := eco == "npm" || eco == "Go"; e.OwnSemverRanges != want {
			t.Errorf("%s: OwnSemverRanges = %v, want %v", eco, e.OwnSemverRanges, want)
		}
	}
	// Package URL types the gate cannot place order as cleanup ordered them.
	for typ, eco := range legacyFallbackEcosystems {
		o, ok := vuln.LookupVersionOrder(typ)
		if !ok {
			t.Errorf("pkg:%s has no version order", typ)
			continue
		}
		for _, a := range versions {
			if got, want := o.IsPrerelease(a), legacyIsPrerelease(eco, a); got != want {
				t.Errorf("pkg:%s: IsPrerelease(%q) = %v, was %v", typ, a, got, want)
			}
			for _, b := range versions {
				c, ok := o.Compare(a, b)
				wc, wok := legacyCompareVersions(eco, a, b)
				if ok != wok || (ok && sign(c) != sign(wc)) {
					t.Errorf("pkg:%s: Compare(%q, %q) = %d, %v; was %d, %v", typ, a, b, c, ok, wc, wok)
				}
			}
		}
	}
}

// TestEveryFormatIsRegistered fails when a package under internal/formats is never added to all.Register.
func TestEveryFormatIsRegistered(t *testing.T) {
	all.Register()
	entries, err := os.ReadDir("..")
	if err != nil {
		t.Fatal(err)
	}
	nameRE := regexp.MustCompile(`(?m)^const Name = "([^"]+)"`)
	var dirs []string
	for _, e := range entries {
		if !e.IsDir() || e.Name() == "all" {
			continue
		}
		files, err := filepath.Glob(filepath.Join("..", e.Name(), "*.go"))
		if err != nil {
			t.Fatal(err)
		}
		name := ""
		for _, f := range files {
			if strings.HasSuffix(f, "_test.go") {
				continue
			}
			src, err := os.ReadFile(f) //nolint:gosec // G304: the repository's own sources
			if err != nil {
				t.Fatal(err)
			}
			if m := nameRE.FindSubmatch(src); m != nil {
				name = string(m[1])
			}
		}
		if name == "" {
			t.Errorf("internal/formats/%s declares no const Name", e.Name())
			continue
		}
		dirs = append(dirs, name)
	}
	slices.Sort(dirs)
	if got := formatNames(); !slices.Equal(got, dirs) {
		t.Errorf("registered formats = %v, packages under internal/formats = %v", got, dirs)
	}
}

func sign(c int) int {
	switch {
	case c < 0:
		return -1
	case c > 0:
		return 1
	}
	return 0
}

func formatNames() []string {
	var out []string
	for _, f := range format.All() {
		out = append(out, f.Name())
	}
	return out
}

// TestEveryFormatRegistersEverything fails when a format lacks a registration the core relies on: Set me up
// snippets, an upload plan, and its OSV ecosystems, each registered with the vulnerability gate (an ordering, and
// a feed or not). It also fails when an ecosystem is registered that no format declares.
func TestEveryFormatRegistersEverything(t *testing.T) {
	all.Register()
	declared := map[string]string{} // ecosystem -> format
	for _, f := range format.All() {
		name := f.Name()
		if _, ok := f.(format.Snippeter); !ok {
			t.Errorf("format %s has no Set me up snippets (format.Snippeter)", name)
		}
		if _, ok := f.(format.Uploader); !ok {
			t.Errorf("format %s has no upload plan (format.Uploader)", name)
		} else {
			checkPlan(t, name, f.(format.Uploader).UploadPlan())
		}
		e, ok := f.(format.Ecosystemer)
		if !ok {
			t.Errorf("format %s does not declare its OSV ecosystems (format.Ecosystemer; none is an answer)", name)
			continue
		}
		for _, eco := range e.Ecosystems() {
			if prev, dup := declared[eco]; dup {
				t.Errorf("ecosystem %s declared by %s and %s", eco, prev, name)
			}
			declared[eco] = name
			if reg, ok := vuln.LookupEcosystem(eco); !ok || reg.Name != eco {
				t.Errorf("format %s declares ecosystem %s but does not register it (vuln.RegisterEcosystem)", name, eco)
			}
		}
	}
	for _, eco := range vuln.RegisteredEcosystems() {
		if _, ok := declared[eco]; !ok {
			t.Errorf("ecosystem %s is registered, but no format declares it", eco)
		}
	}
	for _, f := range format.All() {
		d, ok := format.Describe(f.Name())
		if !ok || d.Name != f.Name() || d.Upload.Accept == nil || d.Ecosystems == nil {
			t.Errorf("Describe(%s) = %+v, %v", f.Name(), d, ok)
		}
	}
}

func checkPlan(t *testing.T, name string, p format.UploadPlan) {
	t.Helper()
	switch p.Kind {
	case format.UploadPath:
	case format.UploadPost:
		if p.Endpoint == "" {
			t.Errorf("format %s posts uploads to no endpoint", name)
		}
	case format.UploadClient:
		if p.Tool == "" || p.Why == "" {
			t.Errorf("format %s names no client, or no reason, for publishing", name)
		}
	default:
		t.Errorf("format %s has upload kind %q", name, p.Kind)
	}
	for _, ext := range p.Accept {
		if !strings.HasPrefix(ext, ".") || ext != strings.ToLower(ext) {
			t.Errorf("format %s accepts %q: extensions are lower case, with the dot", name, ext)
		}
	}
}

// TestUploadPlansUnchanged compares each format's upload plan with the plans the portal held (web/src/uploads.ts)
// before the formats described themselves, for all 29 formats.
func TestUploadPlansUnchanged(t *testing.T) {
	all.Register()
	anyFolder := &format.FolderField{Label: "Folder",
		Hint: "Where in the repository the files go, e.g. releases/1.0. Empty means the top level."}
	paths := map[string]format.UploadPlan{
		"generic": {Kind: "path", Accept: []string{}, Folder: anyFolder},
		"maven": {Kind: "path", Accept: []string{}, Folder: &format.FolderField{Label: "Folder",
			Hint:        "The group, artifact and version as folders. Upload the POM with the artifact; checksums are added for you.",
			Placeholder: "org/example/lib/1.0.0", Required: true}},
		"apk": {Kind: "path", Accept: []string{".apk"}, Folder: &format.FolderField{Label: "Branch and repository",
			Hint:        "Where the package is listed; its architecture comes from the package.",
			Placeholder: "v3.20/main", Required: true, Segments: 2}},
		"apt": {Kind: "path", Accept: []string{".deb"}, Prefix: "upload", Folder: &format.FolderField{
			Label: "Distribution and component", Hint: "Where the package is listed; its architecture comes from the package.",
			Placeholder: "stable/main", Required: true, Segments: 2}},
		"rpm": {Kind: "path", Accept: []string{".rpm"}, Folder: &format.FolderField{Label: "Folder",
			Hint:        "The repository directory clients point at, e.g. el9/x86_64. The file is named from its header.",
			Placeholder: "el9/x86_64"}},
		"conda": {Kind: "path", Accept: []string{".conda", ".tar.bz2"},
			Note: "The package goes in the subdir its info/index.json names."},
		"cran": {Kind: "path", Accept: []string{".tar.gz"}, Prefix: "src/contrib",
			Note: "Source packages named <package>_<version>.tar.gz. Upload binary packages with the API."},
		"composer": {Kind: "path", Accept: []string{".zip"},
			Note: "A zip archive with composer.json; its name and version name the package."},
		"helm": {Kind: "post", Accept: []string{".tgz"}, Endpoint: "api/charts",
			Note: "Chart archives from helm package; Chart.yaml names the chart and version."},
		"rubygems": {Kind: "post", Accept: []string{".gem"}, Endpoint: "api/v1/gems",
			Note: "Gems built with gem build; the specification names the gem and version."},
		"puppet": {Kind: "post", Accept: []string{".tar.gz"}, Endpoint: "v3/releases",
			Note: "Modules built with pdk build or puppet module build; metadata.json names the module and version."},
		"chef": {Kind: "post", Accept: []string{".tgz", ".tar.gz"}, Endpoint: "api/v1/cookbooks",
			Note: "Cookbook tarballs with one top directory; its metadata.json (or metadata.rb) names the cookbook and version."},
		"bazel": {Kind: "post", Accept: []string{".tar.gz", ".tgz"}, Endpoint: "api/modules",
			Note: "Source archives with MODULE.bazel at the top or in one top directory; its module() names the module and version."},
	}
	clients := map[string][2]string{
		"npm":         {"npm publish", "a publish sends the package.json metadata the registry needs along with the tarball"},
		"docker":      {"docker push", "an image is a manifest and its layers, pushed blob by blob"},
		"pypi":        {"twine upload", "an upload carries the distribution's metadata as form fields"},
		"nuget":       {"dotnet nuget push", "a push uses the NuGet client's API key and package protocol"},
		"cargo":       {"cargo publish", "a publish sends the crate's metadata with the crate file"},
		"go":          {"the module zip API", "a module version is a zip with its go.mod and the module path in its paths"},
		"terraform":   {"the module upload API", "a module version's address is its namespace, name, system and version"},
		"conan":       {"conan upload", "a package is a recipe, revisions and binaries uploaded file by file"},
		"pub":         {"dart pub publish", "a publish is a multi-step upload the client drives"},
		"swift":       {"swift package-registry publish", "a release carries its metadata and signature"},
		"vagrant":     {"the box API", "a box is a version, provider and architecture"},
		"huggingface": {"huggingface-cli upload", "a model is a git-like repository of files at a revision"},
		"ansible":     {"ansible-galaxy collection publish", "a collection is published through the Galaxy import API"},
		"gitlfs":      {"git lfs push", "objects are uploaded by git lfs through the batch API"},
		"hex":         {"mix hex.publish", "a package tarball is built and published by mix or rebar3 through the Hex API"},
		"cocoapods":   {"the pod archive API", "a pod version's archive is stored under its name and version"},
	}
	for name, c := range clients {
		paths[name] = format.UploadPlan{Kind: "client", Accept: []string{}, Tool: c[0], Why: c[1]}
	}
	if got := slices.Sorted(maps.Keys(paths)); !slices.Equal(got, formatNames()) {
		t.Fatalf("formats = %v, the table has %v", formatNames(), got)
	}
	for name, want := range paths {
		d, ok := format.Describe(name)
		if !ok || !reflect.DeepEqual(d.Upload, want) {
			t.Errorf("%s upload plan = %+v, was %+v", name, d.Upload, want)
		}
	}
}

// TestGateAndCleanupHooksAreExplicit fails when a format registers an ecosystem, a version order or an upload file
// type without deciding the vulnerability gate's and cleanup's rules for it: how package names compare and which
// names advisories are looked up by (vuln.Ecosystem), how versions are scoped for cleanup (cleanup.RegisterScope),
// and whether the files are content-scanned archives (vuln.RegisterArchiveSuffixes). Add the new format's row.
func TestGateAndCleanupHooksAreExplicit(t *testing.T) {
	all.Register()
	const probe = "Foo_Bar.Baz"
	normalized := map[string]string{"as is": probe, "lower case": "foo_bar.baz", "PEP 503": "foo-bar-baz"}
	ecosystems := map[string]struct {
		normalize string
		names     vuln.AdvisoryNames
	}{
		"AlmaLinux": {"as is", vuln.ByNameAndSource}, "Rocky Linux": {"as is", vuln.ByNameAndSource},
		"Red Hat": {"as is", vuln.ByNameAndSource}, "Amazon Linux": {"as is", vuln.ByNameAndSource},
		"SUSE Linux Enterprise": {"as is", vuln.ByNameAndSource}, "openSUSE Leap": {"as is", vuln.ByNameAndSource},
		"Debian": {"as is", vuln.BySource},
		"Ubuntu": {"as is", vuln.BySource}, "Alpine": {"as is", vuln.BySource},
		"PyPI": {"PEP 503", vuln.ByName}, "NuGet": {"lower case", vuln.ByName}, "Packagist": {"lower case", vuln.ByName},
		"ConanCenter": {"lower case", vuln.ByName}, "Go": {"lower case", vuln.ByName},
		"SwiftURL": {"lower case", vuln.ByName}, "npm": {"as is", vuln.ByName}, "Maven": {"as is", vuln.ByName},
		"crates.io": {"as is", vuln.ByName}, "RubyGems": {"as is", vuln.ByName}, "Pub": {"as is", vuln.ByName},
		"CRAN": {"as is", vuln.ByName}, "Hex": {"as is", vuln.ByName}, "conda": {"as is", vuln.ByName},
		"Terraform": {"as is", vuln.ByName},
	}
	if got := vuln.RegisteredEcosystems(); !slices.Equal(got, slices.Sorted(maps.Keys(ecosystems))) {
		t.Errorf("registered ecosystems = %v, the table has %v", got, slices.Sorted(maps.Keys(ecosystems)))
	}
	for name, want := range ecosystems {
		e, ok := vuln.LookupEcosystem(name)
		if !ok {
			continue
		}
		if got := vuln.NormalizeName(name, probe); got != normalized[want.normalize] {
			t.Errorf("%s compares names %q as %q, want %s", name, probe, got, want.normalize)
		}
		if e.AdvisoryNames != want.names {
			t.Errorf("%s looks advisories up by %v, want %v", name, e.AdvisoryNames, want.names)
		}
	}

	// Every package URL type with a version order of its own decides how cleanup scopes its versions.
	for _, typ := range []string{"apk", "deb", "rpm", "conda", "terraform", "ansible", "cocoapods", "vagrant",
		"cran", "swift", "huggingface", "puppet", "chef", "bazel"} {
		if _, ok := cleanup.LookupScope(typ); !ok {
			t.Errorf("pkg:%s registers no cleanup scope", typ)
		}
	}
	if got := vuln.VersionOrderTypes(); len(got) == 0 {
		t.Error("no package URL type registers a version order")
	}
	for _, typ := range vuln.VersionOrderTypes() {
		if _, ok := cleanup.LookupScope(typ); !ok {
			t.Errorf("pkg:%s has a version order but no cleanup scope (cleanup.RegisterScope; Unscoped is an answer)", typ)
		}
	}

	// Every file type a format's upload plan accepts is either content-scanned or listed here.
	notScanned := map[string]string{
		".apk": "an Alpine package's content is its OS package's", ".deb": "an OS package", ".rpm": "an OS package",
		".conda": "conda packages are not content-scanned", ".tar.bz2": "conda packages are not content-scanned",
	}
	archives := vuln.ArchiveSuffixes()
	for _, f := range format.All() {
		d, _ := format.Describe(f.Name())
		for _, ext := range d.Upload.Accept {
			if _, ok := archives[ext]; !ok && notScanned[ext] == "" {
				t.Errorf("format %s accepts %s files: register them with vuln.RegisterArchiveSuffixes or list them as not scanned", f.Name(), ext)
			}
		}
	}
}

// TestRepositoryFeaturesAreExplicit fails when a format is registered without deciding which format-specific
// repository settings and operations it has (repo.RegisterFeatures) and whether its repositories have a
// distribution setting (repo.RegisterDistributions), or when those change. Add the new format's row; an empty one
// is an answer.
func TestRepositoryFeaturesAreExplicit(t *testing.T) {
	all.Register()
	type row struct {
		features []repo.Feature
		// distros are the distribution IDs the setting accepts, nil for no setting.
		distros []string
	}
	none := row{features: []repo.Feature{}}
	rows := map[string]row{
		"ansible": none, "bazel": none, "cargo": none, "chef": none, "cocoapods": none, "composer": none, "conan": none, "conda": none,
		"cran": none, "gitlfs": none, "helm": none, "hex": none, "huggingface": none, "npm": none, "nuget": none, "pub": none,
		"pypi": none, "puppet": none, "rubygems": none, "swift": none, "terraform": none, "vagrant": none,
		"apk":     {features: []repo.Feature{}, distros: []string{"alpine"}},
		"apt":     {features: []repo.Feature{}, distros: []string{"debian", "ubuntu"}},
		"rpm":     {features: []repo.Feature{}, distros: []string{"almalinux", "amzn", "opensuse-leap", "rhel", "rocky", "sles"}},
		"docker":  {features: []repo.Feature{repo.FeatureCloudAuth}},
		"generic": {features: []repo.Feature{repo.FeatureExportTargets, repo.FeaturePromotion}},
		"go":      {features: []repo.Feature{repo.FeatureSumdbKeys}},
		"maven":   {features: []repo.Feature{repo.FeatureVersionPolicy}},
	}
	var names []string
	for _, f := range format.All() {
		names = append(names, f.Name())
	}
	if want := slices.Sorted(maps.Keys(rows)); !slices.Equal(slices.Sorted(slices.Values(names)), want) {
		t.Errorf("formats = %v, the table has %v: decide the new format's repository features", names, want)
	}
	for name, want := range rows {
		if got := repo.Features(name); !slices.Equal(got, want.features) {
			t.Errorf("format %s registers repository features %v, want %v", name, got, want.features)
		}
		d, ok := format.Describe(name)
		if ok && !slices.Equal(d.Features, want.features) {
			t.Errorf("format %s describes features %v, want %v", name, d.Features, want.features)
		}
		ds, hasDistros := repo.FormatDistributions(name)
		if hasDistros != (want.distros != nil) || (ok && (d.Distribution != nil) != hasDistros) {
			t.Errorf("format %s has a distribution setting: %v (described %+v), want %v", name, hasDistros,
				d.Distribution, want.distros != nil)
			continue
		}
		if !hasDistros {
			continue
		}
		var ids []string
		for _, f := range ds.Families {
			ids = append(ids, f.ID)
		}
		if slices.Sort(ids); !slices.Equal(ids, want.distros) {
			t.Errorf("format %s holds distributions %v, want %v", name, ids, want.distros)
		}
		if ds.Example == "" || d.Distribution.Example != ds.Example || d.Distribution.Note != ds.Note {
			t.Errorf("format %s describes its distribution setting as %+v, registered %+v", name, d.Distribution, ds)
		}
		// The example is a valid setting, which the portal shows as the field's placeholder.
		if _, err := repo.ParseDistribution(name, strings.Fields(ds.Example)[0]); err != nil {
			t.Errorf("format %s: example %q: %v", name, ds.Example, err)
		}
	}
	// Every feature applies to some format: one that none registers is dead code.
	for _, f := range []repo.Feature{repo.FeatureVersionPolicy, repo.FeatureExportTargets, repo.FeatureCloudAuth,
		repo.FeatureSumdbKeys, repo.FeaturePromotion} {
		if len(repo.FormatsWith(f)) == 0 {
			t.Errorf("no format registers %s", f)
		}
	}
}
