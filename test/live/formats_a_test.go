// SPDX-License-Identifier: Apache-2.0

//go:build live

package live

import (
	"bufio"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"testing"

	"github.com/klauspost/compress/zstd"
	"go.yaml.in/yaml/v3"
	"golang.org/x/mod/module"
)

// Gradle, RubyGems, Go modules, NuGet, Cargo, Helm, Composer, conda, CRAN and Pub: each installed with its real
// client, and checked against the checksums its upstream publishes.

func init() {
	moreFormats["gradle"] = gradleFormat
	moreFormats["rubygems"] = rubygemsFormat
	moreFormats["go"] = goFormat
	moreFormats["nuget"] = nugetFormat
	moreFormats["cargo"] = cargoFormat
	moreFormats["helm"] = helmFormat
	moreFormats["composer"] = composerFormat
	moreFormats["conda"] = condaFormat
	moreFormats["cran"] = cranFormat
	moreFormats["pub"] = pubFormat
}

const (
	gradleImage   = "gradle:8-jdk21@sha256:adf6cd779c62cc08c75cf243a59a37db42a60640a78e6f87aa8e097d32441178" // 8-jdk21
	rubyImage     = "ruby:3.3@sha256:b4412f52b305201f13b9e4b7c6b3596b9cdc8c86de7c5ded37baa4af80ac2da9"
	goImage       = "golang:1@sha256:69a66737734b5ce5a8fd0d5f4a6f2cfa052d4c5771d9617947b0603680551deb"
	dotnetImage   = "mcr.microsoft.com/dotnet/sdk:9.0@sha256:1dfdb27e9c2c345cb598925ccf6b13719ecfebea8467bd4745c23a3c108cdf84"
	rustImage     = "rust:1-slim@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578"
	helmImage     = "alpine/helm:3@sha256:2dba0a1e8a094be67eeb5e816998dcf21d7ca3b717382f85a14263824bcc2cca"
	composerImage = "composer:2@sha256:7300b1d7254fa3d1db0d6b30f006f7898fc768f28db6720607cb66e59566032f"
	condaImage    = "condaforge/miniforge3:latest@sha256:006e761a6dcdb6e19e885c54616cad054c960a1191ce92fdf6fbbb9b34e9a279"
	rImage        = "r-base:4.6.2@sha256:5e9d21c92dc45630f439aa9931212387d0852227bcfbd1615b10286c4552d12d"
	dartImage     = "dart:3.14@sha256:31b42c0bb0560957418577584c6f4d58f18dd418732a44e44e37b87799e67222"
)

// runClient runs script (after the sums function) with sh in a fresh container of image, and returns its output.
func runClient(t *testing.T, image string, envs []string, script string) string {
	t.Helper()
	args := []string{"run", "--rm", "--network", "host", "--entrypoint", "sh"}
	for _, e := range envs {
		args = append(args, "-e", e)
	}
	return docker(t, append(args, image, "-euc", sums+script)...)
}

// withExtras sets each file's extra checksum from the "EXTRA <checksum> <name>" lines in out.
func withExtras(t *testing.T, out string) []file {
	t.Helper()
	files := parseFiles(t, out)
	for line := range strings.SplitSeq(out, "\n") {
		if f := strings.Fields(line); len(f) == 3 && f[0] == "EXTRA" {
			for i := range files {
				if files[i].name == f[2] {
					files[i].extra = f[1]
				}
			}
		}
	}
	return files
}

// remembered keeps what the upstreams answered, so each checksum is fetched once per run.
var remembered sync.Map

func remember[T any](key string, get func() T) T {
	if v, ok := remembered.Load(key); ok {
		return v.(T)
	}
	v := get()
	remembered.Store(key, v)
	return v
}

// upstreamGet fetches u from the upstream itself, over https only.
func upstreamGet(t *testing.T, u string) []byte {
	t.Helper()
	if !strings.HasPrefix(u, "https://") {
		t.Fatalf("refusing to fetch %s: not https", u)
	}
	code, _, b := upstreamDo(t, "GET", u, nil, nil)
	if code != 200 {
		t.Fatalf("GET %s: %d %.200s", u, code, b)
	}
	return b
}

// oneFile checks that the client reported one file and returns it.
func oneFile(t *testing.T, p pkg, files []file) file {
	t.Helper()
	if len(files) != 1 {
		t.Fatalf("%s %s: the client reported %d files, want 1: %v", p.Name, p.Version, len(files), files)
	}
	return files[0]
}

// Gradle: Maven repositories, Maven Central and the Gradle Plugin Portal.

const (
	mavenCentral = "https://repo.maven.apache.org/maven2"
	pluginPortal = "https://plugins.gradle.org/m2"
)

func gradleUpstream(p pkg) string {
	if p.Upstream != "" {
		return p.Upstream
	}
	return mavenCentral
}

func gradleFormat() *format {
	rs := &repos{}
	f := &format{name: "gradle", repoFormat: "maven", cut: []string{"repo.maven.apache.org", "gradle.org"}}
	f.remoteJSON = func(p pkg) string { return fmt.Sprintf(`{"url":%q}`, gradleUpstream(p)) }
	f.remoteFor = func(t *testing.T, p pkg) string {
		name := "gradle-central-" + run
		if gradleUpstream(p) == pluginPortal {
			name = "gradle-plugins-" + run
		}
		return rs.add(t, name, "maven", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "gradle-"+run, "maven") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		_, jar := mavenPath(p)
		group, artifact, _ := strings.Cut(p.Name, ":")
		out := runClient(t, gradleImage, []string{"REPO=" + lb + "/maven/" + repo + "/", "COORDS=" + p.Name + ":" + p.Version,
			"PLUGIN=" + p.Plugin, "VER=" + p.Version, "CACHED=" + group + "/" + artifact + "/" + p.Version, "JAR=" + jar}, `
mkdir -p /tmp/build && cd /tmp/build
repo="maven { url = uri(\"$REPO\"); isAllowInsecureProtocol = true }"
# A plugin ID is mapped to its implementation module: its marker would have Gradle ask for a marker jar that does
# not exist, which a remote cannot answer with the upstream cut off (it caches files, not their absence).
cat > settings.gradle.kts <<EOF
pluginManagement {
    repositories { $repo }
    resolutionStrategy { eachPlugin { if (requested.id.id == "$PLUGIN") useModule("$COORDS") } }
}
dependencyResolutionManagement { repositories { $repo } }
rootProject.name = "live"
EOF
if [ -n "$PLUGIN" ]; then
	printf 'plugins { id("%s") version "%s" }\n' "$PLUGIN" "$VER" > build.gradle.kts
	task=help
else
	cat > build.gradle.kts <<EOF
plugins { java }
dependencies { implementation("$COORDS") }
tasks.register("fetch") { val cp = configurations.runtimeClasspath; doLast { cp.get().files.forEach { println(it) } } }
EOF
	task=fetch
fi
# Read timeout past the Stashyard rate-limit wait (remote.rateLimitWait, 2m); the Gradle default is 30s.
gradle -q --no-daemon -Dorg.gradle.internal.http.socketTimeout=300000 "$task" >&2
jar=$(ls "${GRADLE_USER_HOME:-$HOME/.gradle}"/caches/modules-2/files-2.1/"$CACHED"/*/"$JAR")
sums "$jar"`)
		return parseFiles(t, out)
	}
	f.pin = "sha1"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		dir, name := mavenPath(p)
		return strings.Fields(string(upstreamGet(t, gradleUpstream(p)+"/"+dir+"/"+name+".sha1")) + " ")[0]
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		_, name := mavenPath(p)
		f.check(t, p, name, oneFile(t, p, files).sha1)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		dir, name := mavenPath(p)
		return "/maven/" + repo + "/" + dir + "/" + name, "/" + name
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		group, artifact, _ := strings.Cut(p.Name, ":")
		rel := strings.ReplaceAll(group, ".", "/") + "/" + artifact + "/maven-metadata.xml"
		return "/maven/" + repo + "/" + rel, "/" + rel
	}
	return f
}

// RubyGems

// gemFile is the file name of a gem version (Classifier is its platform).
func gemFile(p pkg) string {
	if p.Classifier != "" {
		return p.Name + "-" + p.Version + "-" + p.Classifier + ".gem"
	}
	return p.Name + "-" + p.Version + ".gem"
}

func rubygemsFormat() *format {
	rs := &repos{}
	f := &format{name: "rubygems", cut: []string{"rubygems.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://rubygems.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string {
		return rs.add(t, "gems-remote-"+run, "rubygems", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "gems-"+run, "rubygems") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, rubyImage, []string{"SRC=" + lb + "/rubygems/" + repo + "/", "NAME=" + p.Name, "VER=" + p.Version,
			"PLAT=" + p.Classifier, "FILE=" + gemFile(p)}, `
gem install --clear-sources --source "$SRC" --no-document --install-dir /tmp/gems "$NAME" -v "$VER" ${PLAT:+--platform "$PLAT"} >&2
sums /tmp/gems/cache/"$FILE"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		key := strings.TrimSuffix(strings.TrimPrefix(gemFile(p), p.Name+"-"), ".gem")
		// The compact index: "<version>[-<platform>] <deps>|checksum:<sha256>,ruby:...".
		for line := range strings.SplitSeq(string(upstreamGet(t, "https://rubygems.org/info/"+p.Name)), "\n") {
			ver, rest, _ := strings.Cut(line, " ")
			if ver != key {
				continue
			}
			_, reqs, _ := strings.Cut(rest, "|")
			for r := range strings.SplitSeq(reqs, ",") {
				if sum, ok := strings.CutPrefix(r, "checksum:"); ok {
					return sum
				}
			}
		}
		t.Fatalf("rubygems.org lists no checksum for %s", gemFile(p))
		return ""
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, gemFile(p), oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/rubygems/" + repo + "/gems/" + gemFile(p), "/gems/" + gemFile(p)
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/rubygems/" + repo + "/info/" + p.Name, "/info/" + p.Name
	}
	return f
}

// Go modules

// goPath returns the module's path and version as the GOPROXY protocol writes them (upper case as "!" and lower).
func goPath(t *testing.T, p pkg) (string, string) {
	t.Helper()
	mod, err := module.EscapePath(p.Name)
	if err != nil {
		t.Fatal(err)
	}
	ver, err := module.EscapeVersion(p.Version)
	if err != nil {
		t.Fatal(err)
	}
	return mod, ver
}

func goFormat() *format {
	rs := &repos{}
	f := &format{name: "go", cut: []string{"proxy.golang.org", "sum.golang.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://proxy.golang.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "go-remote-"+run, "go", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "go-"+run, "go") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		// The go command verifies every module against the checksum database, which it reaches through the proxy too.
		out := runClient(t, goImage, []string{"GOPROXY=" + lb + "/go/" + repo, "GOTOOLCHAIN=local", "GOFLAGS=-modcacherw",
			"GOMODCACHE=/tmp/modcache", "MOD=" + p.Name, "VER=" + p.Version}, `
mkdir -p /tmp/app && cd /tmp/app && go mod init example.org/app 2>&1 >&2
go get "$MOD@$VER" >&2
go mod download -json "$MOD@$VER" > /tmp/dl.json
zip=$(sed -n 's/^\t"Zip": "\(.*\)",$/\1/p' /tmp/dl.json)
sum=$(sed -n 's/^\t"Sum": "\(.*\)",$/\1/p' /tmp/dl.json)
sums "$zip"
echo "EXTRA $sum $(basename "$zip")"`)
		return withExtras(t, out)
	}
	f.pin = "h1"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		mod, ver := goPath(t, p)
		// The checksum database's record: "<module> <version> h1:<hash>" (the zip) and the go.mod's line.
		for line := range strings.SplitSeq(string(upstreamGet(t, "https://sum.golang.org/lookup/"+mod+"@"+ver)), "\n") {
			if f := strings.Fields(line); len(f) == 3 && f[0] == p.Name && f[1] == p.Version {
				return f[2]
			}
		}
		t.Fatalf("sum.golang.org has no hash for %s@%s", p.Name, p.Version)
		return ""
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		// The hash the go command computed, against sum.golang.org's.
		f.check(t, p, p.Name+"@"+p.Version, oneFile(t, p, files).extra)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		mod, ver := goPath(t, p)
		return "/go/" + repo + "/" + mod + "/@v/" + ver + ".zip", "/" + mod + "/@v/" + ver + ".zip"
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		mod, _ := goPath(t, p)
		return "/go/" + repo + "/" + mod + "/@v/list", "/" + mod + "/@v/list"
	}
	return f
}

// NuGet

func nugetFormat() *format {
	rs := &repos{}
	f := &format{name: "nuget", cut: []string{"nuget.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://api.nuget.org/v3/index.json"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "nuget-remote-"+run, "nuget", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "nuget-"+run, "nuget") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		id, ver := strings.ToLower(p.Name), strings.ToLower(p.Version)
		out := runClient(t, dotnetImage, []string{"SRC=" + lb + "/nuget/" + repo + "/v3/index.json", "ID=" + p.Name,
			"VER=" + p.Version, "NUPKG=" + id + "/" + ver + "/" + id + "." + ver + ".nupkg", "DOTNET_CLI_TELEMETRY_OPTOUT=1",
			"DOTNET_NOLOGO=1"}, `
mkdir -p /work && cd /work
cat > nuget.config <<EOF
<configuration><packageSources><clear /><add key="live" value="$SRC" allowInsecureConnections="true" /></packageSources></configuration>
EOF
cat > app.csproj <<EOF
<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup><TargetFramework>net9.0</TargetFramework><NuGetAudit>false</NuGetAudit></PropertyGroup>
  <ItemGroup><PackageReference Include="$ID" Version="[$VER]" /></ItemGroup>
</Project>
EOF
dotnet restore >&2
sums ~/.nuget/packages/"$NUPKG"`)
		return parseFiles(t, out)
	}
	f.pin = "sha512"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		id, ver := strings.ToLower(p.Name), strings.ToLower(p.Version)
		// The registration leaf names the catalog entry, which carries the package's hash.
		var leaf struct {
			CatalogEntry string `json:"catalogEntry"`
		}
		if err := json.Unmarshal(upstreamGet(t, "https://api.nuget.org/v3/registration5-gz-semver2/"+id+"/"+ver+".json"), &leaf); err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(leaf.CatalogEntry, "https://api.nuget.org/") {
			t.Fatalf("catalog entry %q is not on api.nuget.org", leaf.CatalogEntry)
		}
		var entry struct {
			Hash      string `json:"packageHash"`
			Algorithm string `json:"packageHashAlgorithm"`
		}
		if err := json.Unmarshal(upstreamGet(t, leaf.CatalogEntry), &entry); err != nil {
			t.Fatal(err)
		}
		sum, err := base64.StdEncoding.DecodeString(entry.Hash)
		if err != nil || entry.Algorithm != "SHA512" {
			t.Fatalf("catalog entry hash %q (%s): %v", entry.Hash, entry.Algorithm, err)
		}
		return hex.EncodeToString(sum)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha512)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		id, ver := strings.ToLower(p.Name), strings.ToLower(p.Version)
		file := "/" + id + "." + ver + ".nupkg"
		return "/nuget/" + repo + "/v3-flatcontainer/" + id + "/" + ver + file, file
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/v3-flatcontainer/" + strings.ToLower(p.Name) + "/index.json"
		return "/nuget/" + repo + rel, rel
	}
	return f
}

// Cargo

// crateIndexPath is a crate's index file in a sparse registry: 1/a, 2/ab, 3/a/abc, ab/cd/abcd...
func crateIndexPath(name string) string {
	n := strings.ToLower(name)
	switch len(n) {
	case 1, 2:
		return fmt.Sprintf("%d/%s", len(n), n)
	case 3:
		return "3/" + n[:1] + "/" + n
	}
	return n[:2] + "/" + n[2:4] + "/" + n
}

func cargoFormat() *format {
	rs := &repos{}
	f := &format{name: "cargo", cut: []string{"crates.io"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://index.crates.io/"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "crates-remote-"+run, "cargo", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "crates-"+run, "cargo") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, rustImage, []string{"INDEX=sparse+" + lb + "/cargo/" + repo + "/index/", "NAME=" + p.Name,
			"VER=" + p.Version}, `
mkdir -p "$CARGO_HOME"
cat > "$CARGO_HOME/config.toml" <<EOF
[registries.live]
index = "$INDEX"
[source.crates-io]
replace-with = "live"
EOF
cd /tmp && cargo new -q app && cd app
printf '%s = "=%s"\n' "$NAME" "$VER" >> Cargo.toml
# Past the Stashyard rate-limit wait (2m); the cargo default is 30s.
CARGO_HTTP_TIMEOUT=300 cargo fetch -q >&2
sums "$CARGO_HOME"/registry/cache/*/"$NAME-$VER.crate"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		for line := range strings.SplitSeq(string(upstreamGet(t, "https://index.crates.io/"+crateIndexPath(p.Name))), "\n") {
			var e struct {
				Vers  string `json:"vers"`
				Cksum string `json:"cksum"`
			}
			if json.Unmarshal([]byte(line), &e) == nil && e.Vers == p.Version {
				return e.Cksum
			}
		}
		t.Fatalf("index.crates.io does not list %s %s", p.Name, p.Version)
		return ""
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/crates/" + p.Name + "/" + p.Version + "/download"
		return "/cargo/" + repo + "/api/v1" + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/" + crateIndexPath(p.Name)
		return "/cargo/" + repo + "/index" + rel, rel
	}
	return f
}

// Helm: classic chart repositories, one remote per upstream.

func helmFormat() *format {
	rs := &repos{}
	f := &format{name: "helm", cut: []string{"charts.jetstack.io", "github.io", "github.com", "githubusercontent.com"}}
	f.remoteJSON = func(p pkg) string {
		hosts, _ := json.Marshal(p.FileHosts)
		return fmt.Sprintf(`{"url":%q,"fileHosts":%s}`, p.Upstream, hosts)
	}
	f.remoteFor = func(t *testing.T, p pkg) string {
		u, err := url.Parse(p.Upstream)
		if err != nil {
			t.Fatal(err)
		}
		return rs.add(t, "helm-"+strings.Split(u.Host, ".")[0]+"-"+run, "helm", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "helm-"+run, "helm") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, helmImage, []string{"REPO=" + lb + "/helm/" + repo, "NAME=" + p.Name, "VER=" + p.Version}, `
mkdir -p /tmp/dl
helm repo add live "$REPO" >&2
helm pull live/"$NAME" --version "$VER" -d /tmp/dl >&2
sums /tmp/dl/*.tgz`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		index := remember("helm:"+p.Upstream, func() map[string][]struct{ Version, Digest string } {
			var doc struct {
				Entries map[string][]struct{ Version, Digest string } `yaml:"entries"`
			}
			if err := yaml.Unmarshal(upstreamGet(t, strings.TrimSuffix(p.Upstream, "/")+"/index.yaml"), &doc); err != nil {
				t.Fatal(err)
			}
			return doc.Entries
		})
		for _, e := range index[p.Name] {
			if e.Version == p.Version && e.Digest != "" {
				return e.Digest
			}
		}
		t.Fatalf("%s/index.yaml has no digest for %s %s", p.Upstream, p.Name, p.Version)
		return ""
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		file := "/" + p.Name + "-" + p.Version + ".tgz"
		return "/helm/" + repo + "/charts/" + p.Name + file, file
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		u, err := url.Parse(p.Upstream)
		if err != nil {
			t.Fatal(err)
		}
		return "/helm/" + repo + "/index.yaml", strings.TrimSuffix(u.Path, "/") + "/index.yaml"
	}
	return f
}

// Composer

type composerDist struct {
	URL       string `json:"url"`
	Reference string `json:"reference"`
	Shasum    string `json:"shasum"`
}

// composerVersion returns the dist of version in a Composer 2 package document (p2/<name>.json).
func composerVersion(t *testing.T, doc []byte, p pkg) composerDist {
	t.Helper()
	var d struct {
		Packages map[string][]struct {
			Version string        `json:"version"`
			Dist    *composerDist `json:"dist"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(doc, &d); err != nil {
		t.Fatal(err)
	}
	for _, v := range d.Packages[p.Name] {
		if v.Version == p.Version && v.Dist != nil {
			return *v.Dist
		}
	}
	t.Fatalf("no dist for %s %s", p.Name, p.Version)
	return composerDist{}
}

var githubZipball = regexp.MustCompile(`^https://api\.github\.com/repos/([^/]+)/([^/]+)/zipball/([0-9a-f]{40})$`)

func composerFormat() *format {
	rs := &repos{}
	f := &format{name: "composer", cut: []string{"packagist.org", "github.com", "gitlab.com", "bitbucket.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://repo.packagist.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "php-remote-"+run, "composer", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "php-"+run, "composer") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, composerImage, []string{"REPO=" + lb + "/composer/" + repo, "SPEC=" + p.Name + ":" + p.Version,
			"NAME=" + p.Name, "COMPOSER_CACHE_DIR=/tmp/cache", "COMPOSER_ALLOW_SUPERUSER=1"}, `
mkdir -p /tmp/app && cd /tmp/app
printf '{"repositories":[{"type":"composer","url":"%s"},{"packagist.org":false}],"config":{"secure-http":false}}\n' "$REPO" > composer.json
composer require --no-interaction --no-progress --no-plugins --ignore-platform-reqs "$SPEC" >&2
sums /tmp/cache/files/"$NAME"/*.zip`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		fl := oneFile(t, p, files)
		dist := remember("composer:"+p.Name+"@"+p.Version, func() composerDist {
			return composerVersion(t, upstreamGet(t, "https://repo.packagist.org/p2/"+p.Name+".json"), p)
		})
		if dist.Shasum != "" {
			if fl.sha1 != dist.Shasum {
				t.Errorf("%s %s: sha1 %s, upstream shasum %s", p.Name, p.Version, fl.sha1, dist.Shasum)
			}
			return
		}
		// Packagist lists no checksum: the archive must be GitHub's for the commit the metadata names, fetched
		// directly from codeload.github.com (where api.github.com redirects, without using its rate limit).
		m := githubZipball.FindStringSubmatch(dist.URL)
		if m == nil {
			t.Fatalf("%s %s: no shasum, and %s is not a GitHub archive", p.Name, p.Version, dist.URL)
		}
		want := remember(dist.URL, func() string {
			sum := sha256.Sum256(upstreamGet(t, "https://codeload.github.com/"+m[1]+"/"+m[2]+"/legacy.zip/"+m[3]))
			return hex.EncodeToString(sum[:])
		})
		if fl.sha256 != want {
			t.Errorf("%s %s: sha256 %s, GitHub's archive of %s %s", p.Name, p.Version, fl.sha256, m[3], want)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		_, _, doc := stashyardDo(t, "GET", lb+"/composer/"+repo+"/p2/"+p.Name+".json", nil, nil)
		dist := composerVersion(t, doc, p)
		u, err := url.Parse(dist.URL)
		if err != nil {
			t.Fatal(err)
		}
		return u.Path, "/zipball/" + dist.Reference
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/p2/" + p.Name + ".json"
		return "/composer/" + repo + rel, rel
	}
	return f
}

// conda: Classifier is the package's subdir.

type condaRecord struct {
	Name        string `json:"name"`
	Version     string `json:"version"`
	BuildNumber int    `json:"build_number"`
	SHA256      string `json:"sha256"`
}

// condaRecords streams the upstream subdir's repodata and returns name's records, by file name.
func condaRecords(t *testing.T, subdir, name string) map[string]condaRecord {
	t.Helper()
	return remember("conda:"+subdir+":"+name, func() map[string]condaRecord {
		u := "https://conda.anaconda.org/conda-forge/" + subdir + "/repodata.json.zst"
		res, err := upstreamResponse(t, "GET", u, nil, nil)
		if err != nil {
			t.Fatal(err)
		}
		defer func() { _ = res.Body.Close() }()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("GET %s: %d", u, res.StatusCode)
		}
		zr, err := zstd.NewReader(res.Body)
		if err != nil {
			t.Fatal(err)
		}
		defer zr.Close()
		out := map[string]condaRecord{}
		dec := json.NewDecoder(bufio.NewReaderSize(zr, 1<<20))
		must := func(err error) {
			if err != nil {
				t.Fatalf("%s: %v", u, err)
			}
		}
		_, err = dec.Token() // {
		must(err)
		for dec.More() {
			key, err := dec.Token()
			must(err)
			if key != "packages" && key != "packages.conda" {
				var skip json.RawMessage
				must(dec.Decode(&skip))
				continue
			}
			_, err = dec.Token()
			must(err)
			for dec.More() {
				fn, err := dec.Token()
				must(err)
				var r condaRecord
				must(dec.Decode(&r))
				if r.Name == name {
					out[fn.(string)] = r
				}
			}
			_, err = dec.Token()
			must(err)
		}
		return out
	})
}

// condaFile is the file name of p's newest build upstream.
func condaFile(t *testing.T, p pkg) string {
	t.Helper()
	best, n := "", -1
	for fn, r := range condaRecords(t, p.Classifier, p.Name) {
		if r.Version == p.Version && (r.BuildNumber > n || r.BuildNumber == n && strings.HasSuffix(fn, ".conda")) {
			best, n = fn, r.BuildNumber
		}
	}
	if best == "" {
		t.Fatalf("conda-forge/%s has no %s %s", p.Classifier, p.Name, p.Version)
	}
	return best
}

func condaFormat() *format {
	rs := &repos{}
	f := &format{name: "conda", cut: []string{"anaconda.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://conda.anaconda.org/conda-forge"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "conda-remote-"+run, "conda", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "conda-"+run, "conda") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, condaImage, []string{"CH=" + lb + "/conda/" + repo, "SPEC=" + p.Name + "==" + p.Version,
			"PREFIX=" + p.Name + "-" + p.Version + "-"}, `
# Read timeout past the Stashyard rate-limit wait (2m); the conda default is 60s.
printf "channels: []\nremote_read_timeout_secs: 300\n" > /root/.condarc
conda create -q -y -n live --download-only --override-channels -c "$CH" "$SPEC" >&2
sums $(ls /opt/conda/pkgs/"$PREFIX"*.conda /opt/conda/pkgs/"$PREFIX"*.tar.bz2 2>/dev/null)`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		recs := condaRecords(t, p.Classifier, p.Name)
		fl := oneFile(t, p, files)
		if r, ok := recs[fl.name]; !ok || r.SHA256 != fl.sha256 {
			t.Errorf("%s: sha256 %s, conda-forge/%s repodata %q", fl.name, fl.sha256, p.Classifier, r.SHA256)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/" + p.Classifier + "/" + condaFile(t, p)
		return "/conda/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/" + p.Classifier + "/repodata.json.zst"
		return "/conda/" + repo + rel, rel
	}
	return f
}

// CRAN: source packages. install.packages installs the current version, so packages.json pins current versions.

func cranFormat() *format {
	rs := &repos{}
	f := &format{name: "cran", cut: []string{"r-project.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://cloud.r-project.org"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "cran-remote-"+run, "cran", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "cran-"+run, "cran") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		out := runClient(t, rImage, []string{"REPO=" + lb + "/cran/" + repo, "NAME=" + p.Name, "VER=" + p.Version}, `
mkdir -p /tmp/lib /tmp/dl
Rscript -e 'install.packages(Sys.getenv("NAME"), repos = Sys.getenv("REPO"), lib = "/tmp/lib", destdir = "/tmp/dl")' >&2
v=$(Rscript -e 'cat(packageDescription(Sys.getenv("NAME"), lib.loc = "/tmp/lib")$Version)')
[ "$v" = "$VER" ] || { echo "installed $NAME $v, not $VER: has CRAN a new version? Update packages.json" >&2; exit 1; }
f=/tmp/dl/"$NAME"_"$VER".tar.gz
sums "$f"
echo "EXTRA $(md5sum "$f" | cut -d" " -f1) $(basename "$f")"`)
		return withExtras(t, out)
	}
	f.pin = "md5"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		index := remember("cran:PACKAGES", func() map[string]string {
			// "Package: x\nVersion: 1.0\n...\nMD5sum: ...\n\n" per package.
			out := map[string]string{}
			for entry := range strings.SplitSeq(string(upstreamGet(t, "https://cloud.r-project.org/src/contrib/PACKAGES")), "\n\n") {
				fields := map[string]string{}
				for line := range strings.SplitSeq(entry, "\n") {
					if k, v, ok := strings.Cut(line, ": "); ok {
						fields[k] = v
					}
				}
				out[fields["Package"]+"_"+fields["Version"]] = fields["MD5sum"]
			}
			return out
		})
		want := index[p.Name+"_"+p.Version]
		if want == "" {
			t.Fatalf("%s %s is not in CRAN's PACKAGES: a newer version? update packages.json", p.Name, p.Version)
		}
		return want
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).extra)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/src/contrib/" + p.Name + "_" + p.Version + ".tar.gz"
		return "/cran/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/cran/" + repo + "/src/contrib/PACKAGES.gz", "/src/contrib/PACKAGES.gz"
	}
	return f
}

// Pub

func pubFormat() *format {
	rs := &repos{}
	f := &format{name: "pub", cut: []string{"pub.dev", "pub.dartlang.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://pub.dev"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "pub-remote-"+run, "pub", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "pub-"+run, "pub") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		// dart pub checks each archive against the listing's sha256 and records the hash of what it downloaded.
		out := runClient(t, dartImage, []string{"PUB_HOSTED_URL=" + lb + "/pub/" + repo, "PUB_CACHE=/tmp/pub-cache",
			"NAME=" + p.Name, "VER=" + p.Version}, `
mkdir -p /tmp/app && cd /tmp/app
printf 'name: app\npublish_to: none\nenvironment:\n  sdk: ^3.0.0\ndependencies:\n  %s: %s\n' "$NAME" "$VER" > pubspec.yaml
dart pub get >&2
echo "FILE - $(cat /tmp/pub-cache/hosted-hashes/*/"$NAME-$VER.sha256") - $NAME-$VER.tar.gz"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		var doc struct {
			Versions []struct {
				Version string `json:"version"`
				SHA256  string `json:"archive_sha256"`
			} `json:"versions"`
		}
		if err := json.Unmarshal(upstreamGet(t, "https://pub.dev/api/packages/"+p.Name), &doc); err != nil {
			t.Fatal(err)
		}
		for _, v := range doc.Versions {
			if v.Version == p.Version {
				return v.SHA256
			}
		}
		t.Fatalf("pub.dev does not list %s %s", p.Name, p.Version)
		return ""
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/pub/" + repo + "/packages/" + p.Name + "/versions/" + p.Version + ".tar.gz", "/" + p.Name + "-" + p.Version + ".tar.gz"
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/api/packages/" + p.Name
		return "/pub/" + repo + rel, rel
	}
	return f
}
