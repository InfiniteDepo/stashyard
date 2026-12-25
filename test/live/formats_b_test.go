// SPDX-License-Identifier: Apache-2.0

//go:build live

package live

// Live tests for apt, apk, rpm, Terraform, Conan, CocoaPods, Swift, Hugging Face, Git LFS, Ansible Galaxy and
// Vagrant: the same checks as the other formats (installAndCache, singleFlight, metadataRefresh and, where OSV has
// advisories the gate can place, vulnerableBlocked), with each format's real client in a container. Every package is
// checked against what its upstream publishes: signed Release, APKINDEX and repomd.xml files, provider SHA-256
// sums, Conan manifests, Hugging Face and Git LFS object IDs, Galaxy and Vagrant Cloud checksums. GitHub's source
// archives (CocoaPods, Swift) have no published checksum, so they are compared with the archive fetched from GitHub
// directly.

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/md5" //nolint:gosec // Conan manifests list MD5 sums
	"crypto/rand"
	"crypto/sha1" //nolint:gosec // APKINDEX and git blob IDs are SHA-1
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net/url"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
	"github.com/ulikunitz/xz"
)

// pkgB is a packages.json entry of these formats: a pkg, and what some formats need besides.
type pkgB struct {
	pkg
	// Size is a Git LFS object's size.
	Size int64 `json:"size"`
	// Files are the files of a Hugging Face repository to download; the first is used for single-flight.
	Files []string `json:"files"`
}

var (
	extrasMu sync.Mutex
	extras   = map[string]pkgB{}
)

func extra(format string, p pkg) pkgB {
	extrasMu.Lock()
	defer extrasMu.Unlock()
	return extras[format+"|"+p.Name+"@"+p.Version]
}

// formatsB returns these formats and their packages from packages.json, for TestLive.
func formatsB(t *testing.T) map[string]formatPkgs {
	t.Helper()
	b, err := os.ReadFile("packages.json")
	if err != nil {
		t.Fatal(err)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(b, &raw); err != nil {
		t.Fatal(err)
	}
	ctors := map[string]func() *format{
		"apt": aptFormat, "apk": apkFormat, "rpm": rpmFormat, "terraform": terraformFormat, "conan": conanFormat,
		"cocoapods": cocoapodsFormat, "swift": swiftFormat, "huggingface": huggingfaceFormat, "gitlfs": gitlfsFormat,
		"ansible": ansibleFormat, "vagrant": vagrantFormat, "hex": hexFormat, "puppet": puppetFormat,
		"chef": chefFormat, "bazel": bazelFormat,
	}
	out := map[string]formatPkgs{}
	for name, ctor := range ctors {
		var list []pkgB
		if r, ok := raw[name]; ok {
			if err := json.Unmarshal(r, &list); err != nil {
				t.Fatalf("packages.json %s: %v", name, err)
			}
		}
		var pkgs []pkg
		extrasMu.Lock()
		for _, p := range list {
			extras[name+"|"+p.Name+"@"+p.Version] = p
			pkgs = append(pkgs, p.pkg)
		}
		extrasMu.Unlock()
		out[name] = formatPkgs{ctor(), pkgs}
	}
	return out
}

// shared helpers

// memo runs fn once per key and keeps its result; a run that fails fatally is retried by the next caller.
type memo[T any] struct {
	mu   sync.Mutex
	done map[string]T
}

func (o *memo[T]) get(t *testing.T, key string, fn func() T) T {
	t.Helper()
	o.mu.Lock()
	defer o.mu.Unlock()
	if v, ok := o.done[key]; ok {
		return v
	}
	v := fn() // a fatal failure in fn leaves nothing cached
	if o.done == nil {
		o.done = map[string]T{}
	}
	o.done[key] = v
	return v
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// writeTemp writes b to a new file in the test's temporary directory, readable by containers.
func writeTemp(t *testing.T, name string, b []byte) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // mounted read-only into client containers
		t.Fatal(err)
	}
	p := filepath.Join(dir, name)
	if err := os.WriteFile(p, b, 0o644); err != nil { //nolint:gosec // a public key or test certificate
		t.Fatal(err)
	}
	return p
}

// repoKey returns a local or virtual repository's signing key.
func repoKey(t *testing.T, u string) []byte {
	t.Helper()
	code, _, b := stashyardDo(t, "GET", lb+u, nil, nil)
	if code != 200 {
		t.Fatalf("%s: %d %.200s", u, code, b)
	}
	return b
}

var images memo[string]

// clientImage builds (once per run, then from Docker's cache) an image with a client installed.
func clientImage(t *testing.T, tag, dockerfile string) string {
	t.Helper()
	return images.get(t, tag, func() string {
		cmd := exec.Command("docker", "build", "-q", "-t", tag, "-")
		cmd.Stdin = strings.NewReader(dockerfile)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("build %s: %v\n%s", tag, err, out)
		}
		return tag
	})
}

// imageFile returns a file from an image (a distribution's keys).
func imageFile(t *testing.T, image, file string) []byte {
	t.Helper()
	return []byte(docker(t, "run", "--rm", "--entrypoint", "cat", image, file))
}

// TLS: SwiftPM and Terraform's network mirrors talk to registries over https only, so a throwaway nginx
// terminates TLS for registry.example.org in front of the load balancer, as the client tests do.

const tlsHost = "registry.example.org"

var (
	tlsPort  = env("STASHYARD_LIVE_TLS_PORT", "8443")
	tlsCerts memo[string]
)

// tlsProxy makes sure the TLS proxy runs for t and returns the directory of its certificate (cert.pem).
func tlsProxy(t *testing.T) string {
	t.Helper()
	dir := tlsCerts.get(t, "certs", func() string { return tlsCertDir(t) })
	name := "stashyard-live-tls-" + run
	if out, err := exec.Command("docker", "inspect", "-f", "{{.State.Running}}", name).Output(); err == nil && strings.TrimSpace(string(out)) == "true" {
		return dir
	}
	upstream := strings.TrimPrefix(strings.TrimPrefix(lb, "http://"), "https://")
	conf := fmt.Sprintf(`events {}
http {
	client_max_body_size 0;
	server {
		listen %s ssl;
		server_name %s;
		ssl_certificate /certs/cert.pem;
		ssl_certificate_key /certs/key.pem;
		location / {
			proxy_pass http://%s;
			proxy_set_header Host $http_host;
			proxy_set_header X-Forwarded-Proto https;
			proxy_buffering off;
			proxy_read_timeout 300s;
		}
	}
}
`, tlsPort, tlsHost, upstream)
	cf := writeTemp(t, "nginx.conf", []byte(conf))
	docker(t, "run", "-d", "--name", name, "--network", "host", "-v", dir+":/certs:ro", "-v", cf+":/etc/nginx/nginx.conf:ro", "nginx:1-alpine@sha256:15306c4d74667b1bc983f3683fd35331b2eceb1325c860df6905b568b3a0ebbb")
	t.Cleanup(func() { _ = exec.Command("docker", "rm", "-f", name).Run() })
	for range 30 {
		if exec.Command("docker", "exec", name, "wget", "-q", "-O", "/dev/null", "--no-check-certificate", "https://127.0.0.1:"+tlsPort+"/healthz").Run() == nil {
			return dir
		}
		time.Sleep(time.Second)
	}
	t.Fatalf("the TLS proxy did not start: %s", docker(t, "logs", name))
	return ""
}

// tlsCertDir writes a throwaway self-signed certificate for tlsHost.
func tlsCertDir(t *testing.T) string {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: tlsHost}, DNSNames: []string{tlsHost},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(24 * time.Hour), IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	kb, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	dir, err := os.MkdirTemp("", "stashyard-live-tls-")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o755); err != nil { //nolint:gosec // mounted read-only into the proxy and client containers
		t.Fatal(err)
	}
	// The key is throwaway and read by nginx in its container.
	if err := os.WriteFile(filepath.Join(dir, "key.pem"), pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: kb}), 0o644); err != nil { //nolint:gosec // throwaway test key
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o644); err != nil { //nolint:gosec // a public certificate
		t.Fatal(err)
	}
	return dir
}

// tlsBase is the https URL of the stack through the TLS proxy.
func tlsBase() string { return "https://" + tlsHost + ":" + tlsPort }

// tlsArgs are the docker run arguments for a client that reaches the stack through the TLS proxy.
func tlsArgs(t *testing.T) []string {
	dir := tlsProxy(t)
	return []string{"--network", "host", "--add-host", tlsHost + ":127.0.0.1", "-v", dir + "/cert.pem:/certs/cert.pem:ro"}
}

// apt: Debian bookworm, whose point releases have ended, so its main component no longer changes (nor do its
// backports, which hold the vulnerable fixture's fixed version). The remote's trusted keyring is the Debian archive
// keyring; the virtual repository re-signs with its own key.

const (
	debianImage   = "debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e"
	debianArchive = "https://deb.debian.org/debian"
	debianDist    = "bookworm"
	// debianBackports is searched for packages bookworm does not have.
	debianBackports = "bookworm-backports"
)

type debEntry struct{ filename, sha256 string }

var debIndex memo[map[string]debEntry]

// debianPackages returns a bookworm suite's main amd64 packages by name=version: InRelease verified against the
// Debian archive keyring, Packages.xz against InRelease, as apt does.
func debianPackages(t *testing.T, suite string) map[string]debEntry {
	t.Helper()
	return debIndex.get(t, suite, func() map[string]debEntry {
		keys, err := openpgp.ReadKeyRing(bytes.NewReader(imageFile(t, debianImage, "/usr/share/keyrings/debian-archive-keyring.gpg")))
		if err != nil {
			t.Fatal(err)
		}
		block, _ := clearsign.Decode(upstreamGet(t, debianArchive+"/dists/"+suite+"/InRelease"))
		if block == nil {
			t.Fatal("InRelease is not clearsigned")
		}
		if _, err := block.VerifySignature(keys, nil); err != nil {
			t.Fatalf("InRelease does not verify against the Debian archive keyring: %v", err)
		}
		want := ""
		inSHA := false
		for line := range strings.SplitSeq(string(block.Plaintext), "\n") {
			if !strings.HasPrefix(line, " ") {
				inSHA = strings.HasPrefix(line, "SHA256:")
				continue
			}
			if f := strings.Fields(line); inSHA && len(f) == 3 && f[2] == "main/binary-amd64/Packages.xz" {
				want = f[0]
			}
		}
		xzb := upstreamGet(t, debianArchive+"/dists/"+suite+"/main/binary-amd64/Packages.xz")
		if want == "" || sha256Hex(xzb) != want {
			t.Fatalf("%s Packages.xz sha256 %s, InRelease %q", suite, sha256Hex(xzb), want)
		}
		zr, err := xz.NewReader(bytes.NewReader(xzb))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]debEntry{}
		sc := bufio.NewScanner(zr)
		sc.Buffer(make([]byte, 1<<20), 1<<20)
		var name, version string
		var e debEntry
		for sc.Scan() {
			k, v, _ := strings.Cut(sc.Text(), ": ")
			switch k {
			case "Package":
				name = v
			case "Version":
				version = v
			case "Filename":
				e.filename = v
			case "SHA256":
				e.sha256 = v
			case "":
				if name != "" {
					out[name+"="+version] = e
				}
				name, version, e = "", "", debEntry{}
			}
		}
		if name != "" {
			out[name+"="+version] = e
		}
		if err := sc.Err(); err != nil {
			t.Fatal(err)
		}
		return out
	})
}

// debianEntry finds p in bookworm, or else in bookworm-backports (the pool is shared, so one remote serves both).
func debianEntry(t *testing.T, p pkg) debEntry {
	t.Helper()
	for _, suite := range []string{debianDist, debianBackports} {
		if e, ok := debianPackages(t, suite)[p.Name+"="+p.Version]; ok {
			return e
		}
	}
	t.Fatalf("%s=%s is not in %s or %s main", p.Name, p.Version, debianDist, debianBackports)
	return debEntry{}
}

func aptFormat() *format {
	rs := &repos{}
	var keyOnce sync.Once
	f := &format{name: "apt", cut: []string{"deb.debian.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + debianArchive + `","distribution":"debian:12"}` }
	f.remoteFor = func(t *testing.T, p pkg) string {
		name := rs.add(t, "apt-remote-"+run, "apt", f.remoteJSON(p))
		keyOnce.Do(func() {
			kr := imageFile(t, debianImage, "/usr/share/keyrings/debian-archive-keyring.gpg")
			if code, _, b := stashyardDo(t, "PUT", lb+"/apt/"+name+"/trusted.gpg", bytes.NewReader(kr), admin); code != 204 {
				t.Fatalf("store the trusted keyring: %d %s", code, b)
			}
		})
		return name
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "apt-"+run, "apt") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		args := []string{"run", "--rm", "--network", "host", "-e", "REPO=" + lb + "/apt/" + repo, "-e", "SPEC=" + p.Name + "=" + p.Version,
			"-e", "KEY=/usr/share/keyrings/debian-archive-keyring.gpg"}
		if repo == "apt-"+run {
			key := writeTemp(t, "stash.gpg", repoKey(t, "/apt/"+repo+"/key.gpg"))
			args = append(args, "-v", key+":/stash.gpg:ro", "-e", "KEY=/stash.gpg")
		}
		out := docker(t, append(args, debianImage, "sh", "-euc", sums+`
rm -f /etc/apt/sources.list /etc/apt/sources.list.d/*
echo "deb [signed-by=$KEY] $REPO bookworm main" > /etc/apt/sources.list.d/stash.list
apt-get update -q >/tmp/update.log 2>&1 || { cat /tmp/update.log >&2; exit 1; }
if grep "^W:" /tmp/update.log >&2; then echo "apt-get update warned" >&2; exit 1; fi
mkdir -m 777 /tmp/dl && cd /tmp/dl && apt-get download -q "$SPEC" >&2
sums /tmp/dl/*.deb`)...)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string { return debianEntry(t, p).sha256 } // from the signed Packages
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+"="+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		e := debianEntry(t, p)
		return "/apt/" + repo + "/" + e.filename, "/" + path.Base(e.filename)
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/apt/" + repo + "/dists/" + debianDist + "/InRelease", "/dists/" + debianDist + "/InRelease"
	}
	return f
}

// apk: Alpine 3.18, past its end of life, so its main repository no longer changes. The remote's trusted keys are
// the Alpine keys; the virtual repository re-signs with its own.

const (
	alpineImage  = "alpine:3.18@sha256:de0eb0b3f2a47ba1eb89389859a9bd88b28e82f5826b6969ad604979713c2d4f"
	alpineMirror = "https://dl-cdn.alpinelinux.org/alpine"
	alpineBranch = "v3.18"
)

var (
	apkIndex  memo[map[string]string]
	apkSHA256 memo[string]
)

// alpineIndex returns the upstream APKINDEX's control-section checksums (C:, "Q1" and a base64 SHA-1) by
// name-version. apk itself checks the index's signature.
func alpineIndex(t *testing.T) map[string]string {
	t.Helper()
	return apkIndex.get(t, alpineBranch, func() map[string]string {
		zr, err := gzip.NewReader(bytes.NewReader(upstreamGet(t, alpineMirror+"/"+alpineBranch+"/main/x86_64/APKINDEX.tar.gz")))
		if err != nil {
			t.Fatal(err)
		}
		tr := tar.NewReader(zr)
		out := map[string]string{}
		for {
			h, err := tr.Next()
			if err != nil {
				t.Fatalf("APKINDEX: %v", err)
			}
			if h.Name != "APKINDEX" {
				continue
			}
			b, err := io.ReadAll(tr)
			if err != nil {
				t.Fatal(err)
			}
			for rec := range strings.SplitSeq(string(b), "\n\n") {
				var c, n, v string
				for line := range strings.SplitSeq(rec, "\n") {
					switch {
					case strings.HasPrefix(line, "C:"):
						c = line[2:]
					case strings.HasPrefix(line, "P:"):
						n = line[2:]
					case strings.HasPrefix(line, "V:"):
						v = line[2:]
					}
				}
				if n != "" {
					out[n+"-"+v] = c
				}
			}
			return out
		}
	})
}

// byteReader reads b and counts what it has read; gzip uses ReadByte without read-ahead, so n is exact.
type byteReader struct {
	b []byte
	n int
}

func (r *byteReader) Read(p []byte) (int, error) {
	if r.n >= len(r.b) {
		return 0, io.EOF
	}
	k := copy(p, r.b[r.n:])
	r.n += k
	return k, nil
}

func (r *byteReader) ReadByte() (byte, error) {
	if r.n >= len(r.b) {
		return 0, io.EOF
	}
	r.n++
	return r.b[r.n-1], nil
}

// apkControlSum is the APKINDEX checksum of a package: the SHA-1 of its second gzip stream (the control section,
// after the signature).
func apkControlSum(b []byte) (string, error) {
	r := &byteReader{b: b}
	var ends []int
	for range 2 {
		zr, err := gzip.NewReader(r)
		if err != nil {
			return "", err
		}
		zr.Multistream(false)
		if _, err := io.Copy(io.Discard, zr); err != nil {
			return "", err
		}
		ends = append(ends, r.n)
	}
	s := sha1.Sum(b[ends[0]:ends[1]]) //nolint:gosec // the APKINDEX checksum is SHA-1
	return "Q1" + base64.StdEncoding.EncodeToString(s[:]), nil
}

// alpineSHA256 returns the sha256 of a package fetched from the mirror, after checking it against the APKINDEX.
func alpineSHA256(t *testing.T, p pkg) string {
	t.Helper()
	return apkSHA256.get(t, p.Name+"-"+p.Version, func() string {
		want, ok := alpineIndex(t)[p.Name+"-"+p.Version]
		if !ok {
			t.Fatalf("%s-%s is not in %s main", p.Name, p.Version, alpineBranch)
		}
		b := upstreamGet(t, alpineMirror+"/"+alpineBranch+"/main/x86_64/"+p.Name+"-"+p.Version+".apk")
		got, err := apkControlSum(b)
		if err != nil || got != want {
			t.Fatalf("%s-%s from the mirror: control checksum %s (%v), APKINDEX %s", p.Name, p.Version, got, err, want)
		}
		return sha256Hex(b)
	})
}

func apkFormat() *format {
	rs := &repos{}
	var keyOnce sync.Once
	f := &format{name: "apk", cut: []string{"dl-cdn.alpinelinux.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + alpineMirror + `","distribution":"alpine:` + alpineBranch + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string {
		name := rs.add(t, "apk-remote-"+run, "apk", f.remoteJSON(p))
		keyOnce.Do(func() {
			for k := range strings.FieldsSeq(docker(t, "run", "--rm", alpineImage, "ls", "/etc/apk/keys")) {
				b := imageFile(t, alpineImage, "/etc/apk/keys/"+k)
				if code, _, rb := stashyardDo(t, "PUT", lb+"/apk/"+name+"/trusted/"+k, bytes.NewReader(b), admin); code != 204 {
					t.Fatalf("store the trusted key %s: %d %s", k, code, rb)
				}
			}
		})
		return name
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "apk-"+run, "apk") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		args := []string{"run", "--rm", "--network", "host", "-e", "REPO=" + lb + "/apk/" + repo + "/" + alpineBranch + "/main",
			"-e", "NAME=" + p.Name, "-e", "FILE=" + p.Name + "-" + p.Version + ".apk"}
		if repo == "apk-"+run {
			name := "stashyard-" + repo + ".rsa.pub"
			key := writeTemp(t, name, repoKey(t, "/apk/"+repo+"/keys/"+name))
			args = append(args, "-v", key+":/etc/apk/keys/"+name+":ro")
		}
		out := docker(t, append(args, alpineImage, "sh", "-euc", sums+`
echo "$REPO" > /etc/apk/repositories
apk update >/tmp/update.log 2>&1 || { cat /tmp/update.log >&2; exit 1; }
if grep -i "warning\|untrusted" /tmp/update.log >&2; then echo "apk update warned" >&2; exit 1; fi
# apk fetch takes no version: the branch has one, which must be the one asked for.
mkdir /tmp/dl && apk fetch -q -o /tmp/dl "$NAME" >&2
[ -f "/tmp/dl/$FILE" ] || { ls /tmp/dl >&2; echo "fetched another version than $FILE" >&2; exit 1; }
sums "/tmp/dl/$FILE"`)...)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = alpineSHA256 // from the mirror, checked against APKINDEX
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+"-"+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		file := p.Name + "-" + p.Version + ".apk"
		return "/apk/" + repo + "/" + alpineBranch + "/main/x86_64/" + file, "/" + file
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := alpineBranch + "/main/x86_64/APKINDEX.tar.gz"
		return "/apk/" + repo + "/" + rel, "/" + rel
	}
	return f
}

// rpm: Rocky Linux 9.6 BaseOS from the vault, which no longer changes. The remote's trusted keyring is the Rocky
// key; the virtual repository re-signs repomd.xml with its own key.

const (
	rockyImage  = "rockylinux/rockylinux:9@sha256:bb5755f96bec05ff26165e779ec843d7167544be9e50770508f307019a6d05c4"
	rockyRepo   = "https://dl.rockylinux.org/vault/rocky/9.6/BaseOS/x86_64/os"
	rockyKeyPth = "/etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9"
)

type rpmEntry struct{ href, sha256 string }

var rpmIndex memo[map[string]rpmEntry]

type repomd struct {
	Data []struct {
		Type     string `xml:"type,attr"`
		Checksum struct {
			Type  string `xml:"type,attr"`
			Value string `xml:",chardata"`
		} `xml:"checksum"`
		Location struct {
			Href string `xml:"href,attr"`
		} `xml:"location"`
	} `xml:"data"`
}

// rockyPackages returns the repository's x86_64 and noarch packages by name-version-release: repomd.xml verified
// against the Rocky key, primary.xml.gz against repomd.xml, as dnf does.
func rockyPackages(t *testing.T) map[string]rpmEntry {
	t.Helper()
	return rpmIndex.get(t, rockyRepo, func() map[string]rpmEntry {
		keys, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(imageFile(t, rockyImage, rockyKeyPth)))
		if err != nil {
			t.Fatal(err)
		}
		md := upstreamGet(t, rockyRepo+"/repodata/repomd.xml")
		sig := upstreamGet(t, rockyRepo+"/repodata/repomd.xml.asc")
		if _, err := openpgp.CheckArmoredDetachedSignature(keys, bytes.NewReader(md), bytes.NewReader(sig), nil); err != nil {
			t.Fatalf("repomd.xml does not verify against the Rocky key: %v", err)
		}
		var m repomd
		if err := xml.Unmarshal(md, &m); err != nil {
			t.Fatal(err)
		}
		var gz []byte
		for _, d := range m.Data {
			if d.Type == "primary" {
				gz = upstreamGet(t, rockyRepo+"/"+d.Location.Href)
				if d.Checksum.Type != "sha256" || sha256Hex(gz) != d.Checksum.Value {
					t.Fatalf("primary.xml.gz sha256 %s, repomd.xml %s %s", sha256Hex(gz), d.Checksum.Type, d.Checksum.Value)
				}
			}
		}
		zr, err := gzip.NewReader(bytes.NewReader(gz))
		if err != nil {
			t.Fatal(err)
		}
		out := map[string]rpmEntry{}
		dec := xml.NewDecoder(zr)
		for {
			tok, err := dec.Token()
			if errors.Is(err, io.EOF) {
				return out
			}
			if err != nil {
				t.Fatal(err)
			}
			se, ok := tok.(xml.StartElement)
			if !ok || se.Name.Local != "package" {
				continue
			}
			var p struct {
				Name    string `xml:"name"`
				Arch    string `xml:"arch"`
				Version struct {
					Ver string `xml:"ver,attr"`
					Rel string `xml:"rel,attr"`
				} `xml:"version"`
				Checksum struct {
					Type  string `xml:"type,attr"`
					Value string `xml:",chardata"`
				} `xml:"checksum"`
				Location struct {
					Href string `xml:"href,attr"`
				} `xml:"location"`
			}
			if err := dec.DecodeElement(&p, &se); err != nil {
				t.Fatal(err)
			}
			if (p.Arch == "x86_64" || p.Arch == "noarch") && p.Checksum.Type == "sha256" {
				out[p.Name+"-"+p.Version.Ver+"-"+p.Version.Rel] = rpmEntry{href: p.Location.Href, sha256: p.Checksum.Value}
			}
		}
	})
}

func rockyEntry(t *testing.T, p pkg) rpmEntry {
	t.Helper()
	e, ok := rockyPackages(t)[p.Name+"-"+p.Version]
	if !ok {
		t.Fatalf("%s-%s is not in %s", p.Name, p.Version, rockyRepo)
	}
	return e
}

func rpmFormat() *format {
	rs := &repos{}
	var keyOnce sync.Once
	f := &format{name: "rpm", cut: []string{"dl.rockylinux.org"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + rockyRepo + `","distribution":"rocky:9"}` }
	f.remoteFor = func(t *testing.T, p pkg) string {
		name := rs.add(t, "rpm-remote-"+run, "rpm", f.remoteJSON(p))
		keyOnce.Do(func() {
			if code, _, b := stashyardDo(t, "PUT", lb+"/rpm/"+name+"/trusted.gpg", bytes.NewReader(imageFile(t, rockyImage, rockyKeyPth)), admin); code != 204 {
				t.Fatalf("store the trusted keyring: %d %s", code, b)
			}
		})
		return name
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "rpm-"+run, "rpm") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		// The packages are signed with the Rocky key; repomd.xml with the Rocky key (remote) or the virtual
		// repository's (virtual).
		keys := "file://" + rockyKeyPth
		args := []string{"run", "--rm", "--network", "host", "-e", "REPO=" + lb + "/rpm/" + repo + "/", "-e", "SPEC=" + p.Name + "-" + p.Version}
		if repo == "rpm-"+run {
			key := writeTemp(t, "stash.asc", repoKey(t, "/rpm/"+repo+"/repodata/repomd.xml.key"))
			args = append(args, "-v", key+":/stash.asc:ro")
			keys += " file:///stash.asc"
		}
		out := docker(t, append(args, "-e", "KEYS="+keys, rockyImage, "sh", "-euc", sums+`
rm -f /etc/yum.repos.d/*.repo
cat > /etc/yum.repos.d/stash.repo <<EOF
[stash]
name=Stashyard
baseurl=$REPO
gpgcheck=1
repo_gpgcheck=1
gpgkey=$KEYS
EOF
mkdir /tmp/dl
dnf -q -y install --downloadonly --downloaddir=/tmp/dl "$SPEC" >&2
rpm --import /etc/pki/rpm-gpg/RPM-GPG-KEY-Rocky-9
f=$(ls /tmp/dl/"$SPEC".*.rpm)
rpm -K "$f" | grep -q "digests signatures OK" || { rpm -K "$f" >&2; exit 1; }
sums "$f"`)...)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string { return rockyEntry(t, p).sha256 } // from the signed primary.xml
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+"-"+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		e := rockyEntry(t, p)
		return "/rpm/" + repo + "/" + e.href, "/" + path.Base(e.href)
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/rpm/" + repo + "/repodata/repomd.xml", "/repodata/repomd.xml"
	}
	return f
}

// Terraform: providers from registry.terraform.io through the provider network mirror protocol. The name is
// <namespace>/<type>; the archives are on releases.hashicorp.com.

const terraformImage = "hashicorp/terraform:1.17@sha256:6d6999dfef9c3b8c2e2b34bd13cd8c5f856b17565933d505c62add4893891a0f"

func terraformDownload(t *testing.T, p pkg) (filename, shasum string) {
	t.Helper()
	var d struct {
		Filename string `json:"filename"`
		Shasum   string `json:"shasum"`
	}
	upstreamJSON(t, "https://registry.terraform.io/v1/providers/"+p.Name+"/"+p.Version+"/download/linux/amd64", nil, &d)
	return d.Filename, d.Shasum
}

func terraformFormat() *format {
	rs := &repos{}
	f := &format{name: "terraform", cut: []string{"registry.terraform.io", "releases.hashicorp.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://registry.terraform.io"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "tf-remote-"+run, "terraform", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "tf-"+run, "terraform") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		ns, typ, _ := strings.Cut(p.Name, "/")
		_, zh := terraformDownload(t, p)
		// terraform with curl, to fetch the archive the mirror points at: "terraform providers mirror" would not
		// do (it ignores provider_installation and always downloads from the origin registry).
		// linux/amd64 on any host: the archive checked below is the linux_amd64 one.
		image := clientImage(t, "stashyard-live-terraform:1.17", "FROM --platform=linux/amd64 "+terraformImage+"\nRUN apk add --no-cache curl jq\n")
		args := append([]string{"run", "--rm", "--platform", "linux/amd64"}, tlsArgs(t)...)
		out := docker(t, append(args, "-e", "MIRROR="+tlsBase()+"/terraform/"+repo+"/providers/", "-e", "NS="+ns, "-e", "TYPE="+typ,
			"-e", "VERSION="+p.Version, "-e", "ZH="+zh, "--entrypoint", "sh", image, "-euc", sums+`
cat > /tmp/terraformrc <<EOF
provider_installation {
  network_mirror {
    url = "$MIRROR"
  }
}
EOF
export TF_CLI_CONFIG_FILE=/tmp/terraformrc TF_IN_AUTOMATION=1 SSL_CERT_FILE=/certs/cert.pem
mkdir /tmp/project && cd /tmp/project
cat > main.tf <<EOF
terraform {
  required_providers {
    $TYPE = {
      source  = "$NS/$TYPE"
      version = "$VERSION"
    }
  }
}
EOF
terraform init -no-color -input=false >/tmp/init.log 2>&1 || { cat /tmp/init.log >&2; exit 1; }
grep -q "registry.terraform.io/$NS/$TYPE" .terraform.lock.hcl || { echo "not in the lock file" >&2; exit 1; }
# The archive as the mirror serves it: its URL from the version document, relative to that document, which lists
# the registry's SHA-256 as its zh: hash.
DOC="${MIRROR}registry.terraform.io/$NS/$TYPE/$VERSION.json"
curl -fsS --cacert /certs/cert.pem "$DOC" >/tmp/version.json
jq -e --arg h "zh:$ZH" '.archives.linux_amd64.hashes | index($h)' /tmp/version.json >/dev/null || {
  echo "the mirror does not list the registry's zh:$ZH" >&2; cat /tmp/version.json >&2; exit 1; }
URL=$(jq -er '.archives.linux_amd64.url' /tmp/version.json)
case "$URL" in
http://*|https://*) ;;
/*) URL="$(echo "$DOC" | cut -d/ -f1-3)$URL" ;;
*) URL="${DOC%/*}/$URL" ;;
esac
NAME=${URL%%\?*}
NAME=${NAME##*/}
mkdir /tmp/dl
curl -fsS --cacert /certs/cert.pem -o "/tmp/dl/$NAME" "$URL"
# What terraform init installed is that archive: the lock file's h1: hash (the only one terraform records from a
# network mirror) is the one terraform computes for it.
mkdir -p /tmp/fsm/registry.terraform.io/$NS/$TYPE /tmp/check && cp "/tmp/dl/$NAME" /tmp/fsm/registry.terraform.io/$NS/$TYPE/
cp main.tf /tmp/check/ && cd /tmp/check
TF_CLI_CONFIG_FILE=/dev/null terraform providers lock -no-color -fs-mirror=/tmp/fsm -platform=linux_amd64 >/tmp/lock.log 2>&1 || {
  cat /tmp/lock.log >&2; exit 1; }
h1() { grep -o '"h1:[^"]*"' "$1" | sort; }
[ -n "$(h1 /tmp/check/.terraform.lock.hcl)" ] && [ "$(h1 /tmp/check/.terraform.lock.hcl)" = "$(h1 /tmp/project/.terraform.lock.hcl)" ] || {
  echo "the installed provider is not the archive the mirror serves" >&2; cat /tmp/project/.terraform.lock.hcl /tmp/check/.terraform.lock.hcl >&2; exit 1; }
sums /tmp/dl/*`)...)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		name, sum := terraformDownload(t, p)
		if len(files) != 1 || files[0].name != name || files[0].sha256 != sum {
			t.Errorf("%s %s: %v, registry %s %s", p.Name, p.Version, files, name, sum)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		name, _ := terraformDownload(t, p)
		return "/terraform/" + repo + "/providers/registry.terraform.io/" + p.Name + "/" + name, "/" + name
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/terraform/" + repo + "/providers/registry.terraform.io/" + p.Name + "/index.json", "/v1/providers/" + p.Name + "/versions"
	}
	return f
}

// Conan: header-only recipes from ConanCenter (center2.conan.io), which need no compiler. The client reports the
// recipe's and the package's files as recipe~<rrev>~<file> and package~<rrev>~<pkgid>~<prev>~<file>.

const conanCenter = "https://center2.conan.io"

var conanSettings = []string{"-s", "os=Linux", "-s", "arch=x86_64", "-s", "compiler=gcc", "-s", "compiler.version=12",
	"-s", "compiler.libcxx=libstdc++11", "-s", "compiler.cppstd=17", "-s", "build_type=Release"}

func conanRef(p pkg) string { return p.Name + "/" + p.Version + "/_/_" }

// conanManifestSum returns a file's MD5 from a conanmanifest.txt.
func conanManifestSum(manifest []byte, name string) string {
	for line := range strings.SplitSeq(string(manifest), "\n") {
		if n, sum, ok := strings.Cut(strings.TrimSpace(line), ": "); ok && n == name {
			return sum
		}
	}
	return ""
}

func conanFormat() *format {
	rs := &repos{}
	f := &format{name: "conan", cut: []string{"center2.conan.io"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + conanCenter + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "conan-remote-"+run, "conan", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "conan-"+run, "conan") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-conan:2.35.0", "FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7\nRUN pip install --no-cache-dir --root-user-action=ignore conan==2.35.0\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "REMOTE="+lb+"/conan/"+repo, "-e", "REF="+p.Name+"/"+p.Version,
			"-e", "SETTINGS="+strings.Join(conanSettings, " "), image, "sh", "-euc", sums+`
conan profile detect --force >/dev/null 2>&1
conan remote remove conancenter >/dev/null
conan remote add stash "$REMOTE"
conan install --requires="$REF" $SETTINGS -r stash >/tmp/install.log 2>&1 || { cat /tmp/install.log >&2; exit 1; }
# Every file of the recipe and the package against their manifests (which are checked against ConanCenter's below).
conan cache check-integrity "$REF#*:*" >&2
mkdir /tmp/out
python3 - <<'EOF'
import json, os, shutil, subprocess
ref = os.environ["REF"]
def path(r):
    return subprocess.check_output(["conan", "cache", "path", r]).decode().strip()
listing = json.loads(subprocess.check_output(["conan", "list", ref + "#*:*#*", "--format=json"]))
for rd in listing["Local Cache"].values():
    for rrev, rv in rd["revisions"].items():
        for n in ("conanfile.py", "conanmanifest.txt"):
            shutil.copy(os.path.join(path(ref + "#" + rrev), n), "/tmp/out/recipe~%s~%s" % (rrev, n))
        for pid, pv in rv.get("packages", {}).items():
            for prev in pv.get("revisions", {}):
                d = path("%s#%s:%s#%s" % (ref, rrev, pid, prev))
                for n in ("conaninfo.txt", "conanmanifest.txt"):
                    shutil.copy(os.path.join(d, n), "/tmp/out/package~%s~%s~%s~%s" % (rrev, pid, prev, n))
EOF
sums /tmp/out/*`)
		files := parseFiles(t, out)
		if len(files) != 4 {
			t.Fatalf("want a recipe and a package revision, got %v", files)
		}
		return files
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		// Each file as ConanCenter serves it, and each listed in its upstream manifest with that MD5.
		base := conanCenter + "/v2/conans/" + conanRef(p) + "/revisions/"
		for _, fl := range files {
			parts := strings.Split(fl.name, "~")
			var dir string
			switch {
			case parts[0] == "recipe" && len(parts) == 3:
				dir = base + parts[1] + "/files/"
			case parts[0] == "package" && len(parts) == 5:
				dir = base + parts[1] + "/packages/" + parts[2] + "/revisions/" + parts[3] + "/files/"
			default:
				t.Fatalf("unexpected file %s", fl.name)
			}
			name := parts[len(parts)-1]
			b := upstreamGet(t, dir+name)
			if sha256Hex(b) != fl.sha256 {
				t.Errorf("%s: sha256 %s, ConanCenter %s", fl.name, fl.sha256, sha256Hex(b))
			}
			if name != "conanmanifest.txt" {
				sum := md5.Sum(b) //nolint:gosec // Conan manifests list MD5 sums
				if want := conanManifestSum(upstreamGet(t, dir+"conanmanifest.txt"), name); want != hex.EncodeToString(sum[:]) {
					t.Errorf("%s: md5 %x, upstream manifest %q", fl.name, sum, want)
				}
			}
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		var latest struct {
			Revision string `json:"revision"`
		}
		stashyardJSON(t, lb+"/conan/"+repo+"/v2/conans/"+conanRef(p)+"/latest", nil, &latest)
		rel := "/revisions/" + latest.Revision + "/files/conanfile.py"
		return "/conan/" + repo + "/v2/conans/" + conanRef(p) + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		// The latest revision, from the upstream's revisions list.
		rel := "/v2/conans/" + conanRef(p)
		return "/conan/" + repo + rel + "/latest", rel + "/revisions"
	}
	return f
}

// CocoaPods: pods from the trunk CDN whose source is a GitHub tag; the served podspecs point at the server, which
// caches GitHub's tarball. The client reports that tarball, as the podspec it installed from names it.

const cocoapodsCDN = "https://cdn.cocoapods.org"

// podShard is the CDN shard of a pod: the first three hex digits of the MD5 of its name.
func podShard(name string) []string {
	s := md5.Sum([]byte(name)) //nolint:gosec // the CDN's shard scheme
	h := hex.EncodeToString(s[:])
	return []string{h[:1], h[1:2], h[2:3]}
}

func podspecPath(p pkg) string {
	return "Specs/" + strings.Join(podShard(p.Name), "/") + "/" + p.Name + "/" + p.Version + "/" + p.Name + ".podspec.json"
}

var podSHA256 memo[string]

// podSource returns the sha256 of the pod's source tarball fetched from GitHub directly, at the tag its upstream
// podspec names.
func podSource(t *testing.T, p pkg) string {
	t.Helper()
	return podSHA256.get(t, p.Name+"@"+p.Version, func() string {
		var spec struct {
			Source struct {
				Git string `json:"git"`
				Tag string `json:"tag"`
			} `json:"source"`
		}
		upstreamJSON(t, cocoapodsCDN+"/"+podspecPath(p), nil, &spec)
		repo, ok := strings.CutPrefix(strings.TrimSuffix(spec.Source.Git, ".git"), "https://github.com/")
		if !ok || spec.Source.Tag == "" {
			t.Fatalf("%s %s: not a GitHub tag: %+v", p.Name, p.Version, spec.Source)
		}
		return sha256Hex(upstreamGet(t, "https://codeload.github.com/"+repo+"/tar.gz/"+url.PathEscape(spec.Source.Tag)))
	})
}

func cocoapodsFormat() *format {
	rs := &repos{}
	f := &format{name: "cocoapods", cut: []string{"cdn.cocoapods.org", "cdn.jsdelivr.net", "github.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + cocoapodsCDN + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "pods-remote-"+run, "cocoapods", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "pods-"+run, "cocoapods") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-cocoapods:1.16.2", "FROM ruby:3.3@sha256:b4412f52b305201f13b9e4b7c6b3596b9cdc8c86de7c5ded37baa4af80ac2da9\nRUN apt-get update -qq && apt-get install -y -qq rsync >/dev/null && rm -rf /var/lib/apt/lists/* && gem install --no-document cocoapods -v 1.16.2\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "SOURCE="+lb+"/cocoapods/"+repo+"/", "-e", "POD="+p.Name,
			"-e", "VERSION="+p.Version, image, "sh", "-euc", sums+`
mkdir -p /tmp/app && cd /tmp/app
ruby -e 'require "xcodeproj"; p = Xcodeproj::Project.new("App.xcodeproj"); p.new_target(:application, "App", :ios, "13.0"); p.save'
cat > Podfile <<EOF
source "$SOURCE"
platform :ios, "13.0"
install! "cocoapods", integrate_targets: false
target "App" do
  pod "$POD", "$VERSION"
end
EOF
pod install --allow-root >/tmp/install.log 2>&1 || { cat /tmp/install.log >&2; exit 1; }
grep -q "$POD ($VERSION)" Podfile.lock || { cat Podfile.lock >&2; exit 1; }
[ -n "$(ls Pods/$POD)" ] || { echo "$POD is not installed" >&2; exit 1; }
spec=$(find ~/.cocoapods/repos -path "*/$POD/$VERSION/$POD.podspec.json" | head -n 1)
src=$(ruby -rjson -e 'puts JSON.parse(File.read(ARGV[0]))["source"]["http"]' "$spec")
case $src in "${SOURCE%/*/}"/*) ;; *) echo "the podspec's source is not on the server: $src" >&2; exit 1 ;; esac
mkdir /tmp/src && curl -fsS -o "/tmp/src/$POD-$VERSION.tar.gz" "$src"
sums /tmp/src/*`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		want := podSource(t, p)
		if len(files) != 1 || files[0].sha256 != want {
			t.Errorf("%s %s: source sha256 %v, GitHub %s", p.Name, p.Version, files, want)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		var spec struct {
			Source struct {
				HTTP string `json:"http"`
			} `json:"source"`
		}
		stashyardJSON(t, lb+"/cocoapods/"+repo+"/"+podspecPath(p), nil, &spec)
		u, err := url.Parse(spec.Source.HTTP)
		if err != nil || u.Path == "" {
			t.Fatalf("%s %s: served source %q", p.Name, p.Version, spec.Source.HTTP)
		}
		return u.Path, "/tar.gz/" + p.Version
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		shard := "all_pods_versions_" + strings.Join(podShard(p.Name), "_") + ".txt"
		return "/cocoapods/" + repo + "/" + shard, "/" + shard
	}
	return f
}

// Swift: packages from GitHub (scope = owner, name = repository), releases their tags, archives GitHub's zip of
// the tag (codeload.github.com). The name is <owner>/<repository>.

var swiftSHA256 memo[string]

// swiftArchive returns the sha256 of GitHub's zip of the tag, fetched directly.
func swiftArchive(t *testing.T, p pkg) string {
	t.Helper()
	return swiftSHA256.get(t, p.Name+"@"+p.Version, func() string {
		return sha256Hex(upstreamGet(t, "https://codeload.github.com/"+p.Name+"/zip/refs/tags/"+url.PathEscape(p.Version)))
	})
}

func swiftFormat() *format {
	rs := &repos{}
	f := &format{name: "swift", cut: []string{"github.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://github.com"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "swift-remote-"+run, "swift", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "swift-"+run, "swift") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		scope, name, _ := strings.Cut(p.Name, "/")
		image := clientImage(t, "stashyard-live-swift:6.4", "FROM swift:6.4@sha256:10df901a5bd38aaffcf9e321bf7370b7cba12dc1d7c4e878bc79f3b074b79ca7\nRUN apt-get update -qq && apt-get install -y -qq curl >/dev/null && rm -rf /var/lib/apt/lists/*\n")
		args := append([]string{"run", "--rm"}, tlsArgs(t)...)
		out := docker(t, append(args, "-e", "REGISTRY="+tlsBase()+"/swift/"+repo, "-e", "ID="+scope+"."+name,
			"-e", "VERSION="+p.Version, image, "sh", "-euc", sums+`
cp /certs/cert.pem /usr/local/share/ca-certificates/stashyard-test.crt && update-ca-certificates >/dev/null 2>&1
mkdir -p /tmp/app/Sources/App && cd /tmp/app
cat > Package.swift <<EOF
// swift-tools-version:5.9
import PackageDescription
let package = Package(name: "App", dependencies: [.package(id: "$ID", exact: "$VERSION")], targets: [.target(name: "App")])
EOF
echo "let x = 1" > Sources/App/a.swift
swift package-registry set "$REGISTRY"
swift package resolve --cache-path /tmp/cache >/tmp/resolve.log 2>&1 || { cat /tmp/resolve.log >&2; exit 1; }
grep -q "\"kind\" : \"registry\"" Package.resolved || { cat Package.resolved >&2; exit 1; }
[ -f "$(find /tmp/cache/registry/downloads -path "*/$VERSION/Package.swift" | head -n 1)" ] || { echo "$ID $VERSION was not downloaded" >&2; exit 1; }
# SwiftPM keeps only the unpacked archive (after checking it against the release's checksum): the archive it used.
mkdir /tmp/dl && curl -fsS -H "Accept: application/vnd.swift.registry.v1+zip" -o "/tmp/dl/$VERSION.zip" "$REGISTRY/$(echo "$ID" | tr . /)/$VERSION.zip"
sums "/tmp/dl/$VERSION.zip"`)...)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		want := swiftArchive(t, p)
		if len(files) != 1 || files[0].sha256 != want {
			t.Errorf("%s %s: archive sha256 %v, GitHub %s", p.Name, p.Version, files, want)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/swift/" + repo + "/" + strings.ToLower(p.Name) + "/" + p.Version + ".zip", "/zip/refs/tags/" + p.Version
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		_, name, _ := strings.Cut(p.Name, "/")
		return "/swift/" + repo + "/" + strings.ToLower(p.Name), "/" + name + ".git/info/refs"
	}
	return f
}

// Hugging Face: public model repositories at a pinned commit, anonymously. The name is <namespace>/<repository>,
// the version a commit; "files" are the files to download.

type hfSibling struct {
	Name   string `json:"rfilename"`
	BlobID string `json:"blobId"`
	LFS    *struct {
		SHA256 string `json:"sha256"`
	} `json:"lfs"`
}

var hfInfo memo[map[string]hfSibling]

func hfSiblings(t *testing.T, p pkg) map[string]hfSibling {
	t.Helper()
	return hfInfo.get(t, p.Name+"@"+p.Version, func() map[string]hfSibling {
		var info struct {
			SHA      string      `json:"sha"`
			Siblings []hfSibling `json:"siblings"`
		}
		upstreamJSON(t, "https://huggingface.co/api/models/"+p.Name+"/revision/"+p.Version+"?blobs=true", nil, &info)
		if info.SHA != p.Version {
			t.Fatalf("%s: revision %s, want %s", p.Name, info.SHA, p.Version)
		}
		out := map[string]hfSibling{}
		for _, s := range info.Siblings {
			out[s.Name] = s
		}
		return out
	})
}

func gitBlobID(b []byte) string {
	h := sha1.New() //nolint:gosec // git blob IDs are SHA-1
	fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

var hfSmall memo[string]

func huggingfaceFormat() *format {
	rs := &repos{}
	f := &format{name: "huggingface", cut: []string{"huggingface.co", "hf.co"}}
	f.remoteJSON = func(pkg) string { return `{"url":"https://huggingface.co"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "hf-remote-"+run, "huggingface", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "hf-"+run, "huggingface") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-hf:2.7.0", "FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7\nRUN pip install --no-cache-dir --root-user-action=ignore huggingface_hub==2.7.0\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "HF_ENDPOINT="+lb+"/huggingface/"+repo, "-e", "ID="+p.Name,
			"-e", "REVISION="+p.Version, "-e", "FILES="+strings.Join(extra("huggingface", p).Files, ","), "-e", "HF_HUB_DISABLE_TELEMETRY=1",
			"-e", "HF_HUB_DISABLE_PROGRESS_BARS=1", "-e", "HF_HOME=/tmp/hf", image, "python", "-c", `
import hashlib, os
from huggingface_hub import snapshot_download
files = os.environ["FILES"].split(",")
d = snapshot_download(os.environ["ID"], revision=os.environ["REVISION"], allow_patterns=files)
for n in files:
    b = open(os.path.join(d, n), "rb").read()
    print("FILE", hashlib.sha1(b).hexdigest(), hashlib.sha256(b).hexdigest(), hashlib.sha512(b).hexdigest(), n)
`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		sibs := hfSiblings(t, p)
		if len(files) != len(extra("huggingface", p).Files) {
			t.Errorf("%s: files %v", p.Name, files)
		}
		for _, fl := range files {
			s, ok := sibs[fl.name]
			switch {
			case !ok:
				t.Errorf("%s: %s is not in the repository", p.Name, fl.name)
			case s.LFS != nil:
				if fl.sha256 != s.LFS.SHA256 {
					t.Errorf("%s/%s: sha256 %s, Hub %s", p.Name, fl.name, fl.sha256, s.LFS.SHA256)
				}
			default:
				// A small file: its bytes from the Hub, checked against its git blob ID.
				want := hfSmall.get(t, p.Name+"@"+p.Version+"/"+fl.name, func() string {
					b := upstreamGet(t, "https://huggingface.co/"+p.Name+"/resolve/"+p.Version+"/"+fl.name)
					if gitBlobID(b) != s.BlobID {
						t.Fatalf("%s/%s from the Hub: blob %s, want %s", p.Name, fl.name, gitBlobID(b), s.BlobID)
					}
					return sha256Hex(b)
				})
				if fl.sha256 != want {
					t.Errorf("%s/%s: sha256 %s, Hub %s", p.Name, fl.name, fl.sha256, want)
				}
			}
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/" + p.Name + "/resolve/" + p.Version + "/" + extra("huggingface", p).Files[0]
		return "/huggingface/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/api/models/" + p.Name + "/revision/main"
		return "/huggingface/" + repo + rel, rel
	}
	return f
}

// Git LFS: objects of a public Hugging Face repository's LFS endpoint, one remote per endpoint. The name is the
// repository, the version the object's ID (its SHA-256), with its size.

func gitlfsFormat() *format {
	rs := &repos{}
	f := &format{name: "gitlfs", cut: []string{"huggingface.co", "hf.co"}}
	f.remoteJSON = func(p pkg) string { return `{"url":"https://huggingface.co/` + p.Name + `.git/info/lfs"}` }
	f.remoteFor = func(t *testing.T, p pkg) string {
		slug := strings.NewReplacer("/", "-", "_", "-", ".", "-").Replace(strings.ToLower(p.Name))
		return rs.add(t, "lfs-"+slug+"-"+run, "gitlfs", f.remoteJSON(p))
	}
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "lfs-"+run, "gitlfs") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-gitlfs:3.22", "FROM alpine:3.22@sha256:49340b346798875b5592e5d420241f2f9cfba5f47e62ebb1446a1b34734e898f\nRUN apk add --no-cache git git-lfs\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "LFS="+lb+"/gitlfs/"+repo, "-e", "OID="+p.Version,
			"-e", fmt.Sprintf("SIZE=%d", extra("gitlfs", p).Size), image, "sh", "-euc", sums+`
git config --global init.defaultBranch main
git lfs install >/dev/null
git init -q /tmp/w && cd /tmp/w
git config lfs.url "$LFS"
mkdir /tmp/out
printf "version https://git-lfs.github.com/spec/v1\noid sha256:%s\nsize %s\n" "$OID" "$SIZE" |
	git lfs smudge object.bin > /tmp/out/object.bin 2>/tmp/smudge.log || { cat /tmp/smudge.log >&2; exit 1; }
sums /tmp/out/object.bin`)
		return parseFiles(t, out)
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		// An object's ID is its SHA-256; the repository's LFS endpoint lists it with that ID and size.
		if len(files) != 1 || files[0].sha256 != p.Version {
			t.Errorf("%s: sha256 %v, object ID %s", p.Name, files, p.Version)
		}
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		return "/gitlfs/" + repo + "/objects/" + p.Version, "/" + gitlfsHref(t, p)
	}
	// Objects are content-addressed: there is no mutable metadata to refresh.
	f.metadataURL = nil
	return f
}

// gitlfsHref returns the last path segment of the upstream's download link for an object (Hugging Face serves
// objects from its CDN under their Xet hash), asking the upstream's batch API directly.
func gitlfsHref(t *testing.T, p pkg) string {
	t.Helper()
	body := fmt.Sprintf(`{"operation":"download","transfers":["basic"],"objects":[{"oid":%q,"size":%d}]}`, p.Version, extra("gitlfs", p).Size)
	code, _, b := upstreamDo(t, "POST", "https://huggingface.co/"+p.Name+".git/info/lfs/objects/batch", strings.NewReader(body),
		map[string]string{"Accept": "application/vnd.git-lfs+json", "Content-Type": "application/vnd.git-lfs+json"})
	var res struct {
		Objects []struct {
			Size    int64 `json:"size"`
			Actions struct {
				Download struct {
					Href string `json:"href"`
				} `json:"download"`
			} `json:"actions"`
		} `json:"objects"`
	}
	if code != 200 || json.Unmarshal(b, &res) != nil || len(res.Objects) != 1 || res.Objects[0].Size != extra("gitlfs", p).Size {
		t.Fatalf("upstream batch for %s: %d %.300s", p.Version, code, b)
	}
	u, err := url.Parse(res.Objects[0].Actions.Download.Href)
	if err != nil || u.Scheme != "https" {
		t.Fatalf("upstream download link %q", res.Objects[0].Actions.Download.Href)
	}
	return path.Base(u.Path)
}

// Ansible: collections from galaxy.ansible.com. The name is <namespace>.<name>.

const galaxy = "https://galaxy.ansible.com/api/"

func galaxySHA256(t *testing.T, p pkg) string {
	t.Helper()
	ns, name, _ := strings.Cut(p.Name, ".")
	var v struct {
		Artifact struct {
			Filename string `json:"filename"`
			SHA256   string `json:"sha256"`
		} `json:"artifact"`
	}
	upstreamJSON(t, galaxy+"v3/plugin/ansible/content/published/collections/index/"+ns+"/"+name+"/versions/"+p.Version+"/", nil, &v)
	if v.Artifact.SHA256 == "" {
		t.Fatalf("%s %s: no sha256 on Galaxy", p.Name, p.Version)
	}
	return v.Artifact.SHA256
}

func ansibleFormat() *format {
	rs := &repos{}
	f := &format{name: "ansible", cut: []string{"galaxy.ansible.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + galaxy + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "ansible-remote-"+run, "ansible", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "ansible-"+run, "ansible") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-ansible:2.22.1", "FROM python:3.13-slim@sha256:168d3a5d10f2152f8e8d77b6843ac82c22a846cfefeef7afdf9aa630404e82a7\nRUN pip install --no-cache-dir --root-user-action=ignore ansible-core==2.22.1\n")
		ns, name, _ := strings.Cut(p.Name, ".")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "SERVER="+lb+"/ansible/"+repo+"/", "-e", "SPEC="+p.Name+":=="+p.Version,
			"-e", "DIR="+ns+"/"+name, "-e", "FILE="+ns+"-"+name+"-"+p.Version+".tar.gz", image, "sh", "-euc", sums+`
mkdir /tmp/work && cd /tmp/work
cat > ansible.cfg <<EOF
[galaxy]
server_list = stash

[galaxy_server.stash]
url = $SERVER
EOF
export ANSIBLE_CONFIG=/tmp/work/ansible.cfg
ansible-galaxy collection install -p /tmp/c "$SPEC" >/tmp/install.log 2>&1 || { cat /tmp/install.log >&2; exit 1; }
test -f "/tmp/c/ansible_collections/$DIR/MANIFEST.json" || { cat /tmp/install.log >&2; exit 1; }
ansible-galaxy collection download --no-deps -p /tmp/dl "$SPEC" >/tmp/download.log 2>&1 || { cat /tmp/download.log >&2; exit 1; }
sums "/tmp/dl/$FILE"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = galaxySHA256
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		file := strings.ReplaceAll(p.Name, ".", "-") + "-" + p.Version + ".tar.gz"
		// Galaxy redirects the artifact to a signed URL of the same name: the first request is the one to count.
		return "/ansible/" + repo + "/download/" + file, "/collections/artifacts/" + file
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		ns, name, _ := strings.Cut(p.Name, ".")
		return "/ansible/" + repo + "/api/v3/collections/" + ns + "/" + name + "/versions/", "/index/" + ns + "/" + name + "/versions/"
	}
	return f
}

// Vagrant: boxes from Vagrant Cloud, anonymously. The name is <org>/<box>, the classifier the provider (amd64
// boxes). Vagrant Cloud redirects box files to HashiCorp's archive and its S3 bucket.

var vagrantFileHosts = []string{"api.cloud.hashicorp.com", "vagrantcloud-files-production.s3-accelerate.amazonaws.com"}

type vagrantProvider struct {
	Name         string `json:"name"`
	Architecture string `json:"architecture"`
	URL          string `json:"url"`
	Checksum     string `json:"checksum"`
	ChecksumType string `json:"checksum_type"`
}

// vagrantBox returns the box's provider entry from a Vagrant Cloud API: the upstream's with get upstreamJSON, or the
// server's with get stashyardJSON.
func vagrantBox(t *testing.T, get func(*testing.T, string, map[string]string, any), base string, p pkg) vagrantProvider {
	t.Helper()
	var box struct {
		Versions []struct {
			Version   string            `json:"version"`
			Providers []vagrantProvider `json:"providers"`
		} `json:"versions"`
	}
	get(t, base+"/api/v2/vagrant/"+p.Name, nil, &box)
	for _, v := range box.Versions {
		for _, pr := range v.Providers {
			if v.Version == p.Version && pr.Name == p.Classifier && (pr.Architecture == "amd64" || pr.Architecture == "") {
				return pr
			}
		}
	}
	t.Fatalf("%s %s (%s, amd64) is not on %s", p.Name, p.Version, p.Classifier, base)
	return vagrantProvider{}
}

func vagrantFormat() *format {
	rs := &repos{}
	f := &format{name: "vagrant", cut: []string{"vagrantcloud.com", "cloud.hashicorp.com", "amazonaws.com"}}
	f.remoteJSON = func(pkg) string {
		b, _ := json.Marshal(vagrantFileHosts)
		return `{"url":"https://vagrantcloud.com","fileHosts":` + string(b) + `}`
	}
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "vagrant-remote-"+run, "vagrant", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "vagrant-"+run, "vagrant") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		// Vagrant from HashiCorp's release, checked against its published SHA-256.
		image := clientImage(t, "stashyard-live-vagrant:2.4.9", `FROM debian:bookworm-slim@sha256:e67eeead736ff7bbe258ef088bff683635c561b1fcfefad0806c1df4ab49ce0e
RUN apt-get update -qq && apt-get install -y -qq --no-install-recommends curl ca-certificates >/dev/null && \
    curl -fsSL -o /tmp/vagrant.deb https://releases.hashicorp.com/vagrant/2.4.9/vagrant_2.4.9-1_amd64.deb && \
    echo "42d830d05e6e9e647f8a5c854d9f5295e319dac74edd37d54b97b4f29cbbd70d  /tmp/vagrant.deb" | sha256sum -c - && \
    apt-get install -y -qq /tmp/vagrant.deb >/dev/null && rm -rf /tmp/vagrant.deb /var/lib/apt/lists/*
`)
		out := docker(t, "run", "--rm", "--network", "host", "-e", "VAGRANT_SERVER_URL="+lb+"/vagrant/"+repo, "-e", "VAGRANT_CHECKPOINT_DISABLE=1",
			"-e", "BOX="+p.Name, "-e", "VERSION="+p.Version, "-e", "PROVIDER="+p.Classifier, image, "sh", "-euc", sums+`
vagrant box add "$BOX" --provider "$PROVIDER" --box-version "$VERSION" --architecture amd64 >/tmp/add.log 2>&1 || { cat /tmp/add.log >&2; exit 1; }
vagrant box list | grep -q "^$BOX *($PROVIDER, $VERSION" || { vagrant box list >&2; exit 1; }
# The box file the metadata names (vagrant keeps only the unpacked box).
url=$(curl -fsS "$VAGRANT_SERVER_URL/api/v2/vagrant/$BOX" | /opt/vagrant/embedded/bin/ruby -rjson -e '
v = JSON.parse(STDIN.read)["versions"].find { |x| x["version"] == ENV["VERSION"] }
puts v["providers"].find { |x| x["name"] == ENV["PROVIDER"] && [nil, "amd64"].include?(x["architecture"]) }["url"]')
case $url in "$VAGRANT_SERVER_URL"/*) ;; *) echo "the box is not on the server: $url" >&2; exit 1 ;; esac
mkdir /tmp/dl && curl -fsS -o /tmp/dl/box.box "$url"
sums /tmp/dl/box.box`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		pr := vagrantBox(t, upstreamJSON, "https://vagrantcloud.com", p)
		if pr.ChecksumType != "sha256" || pr.Checksum == "" {
			t.Fatalf("%s %s: Vagrant Cloud checksum %s %q", p.Name, p.Version, pr.ChecksumType, pr.Checksum)
		}
		return pr.Checksum
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		pr := vagrantBox(t, stashyardJSON, lb+"/vagrant/"+repo, p)
		u, err := url.Parse(pr.URL)
		if err != nil || u.Path == "" {
			t.Fatalf("%s %s: served box URL %q", p.Name, p.Version, pr.URL)
		}
		return u.Path, "/versions/" + p.Version + "/providers/" + p.Classifier + "/amd64/vagrant.box"
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/api/v2/vagrant/" + p.Name
		return "/vagrant/" + repo + rel, rel
	}
	return f
}

// Hex: packages from hex.pm, installed with mix. A remote serves hex.pm's signed registry as it is, so mix uses it as
// HEX_MIRROR with hex.pm's key; the virtual repository signs its own registry, so mix adds it with its key.

const hexpm = "https://repo.hex.pm"

func hexFormat() *format {
	rs := &repos{}
	f := &format{name: "hex", cut: []string{"repo.hex.pm"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + hexpm + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "hex-remote-"+run, "hex", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "hex-"+run, "hex") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		// Hex itself comes from builds.hex.pm when the image is built, not through the server.
		image := clientImage(t, "stashyard-live-hex:1.18", "FROM elixir:1.18@sha256:655f4e816c97653eba05f9f87b66c004ea55819854d4924c86bfc5236199cb5e\nRUN mix local.hex --force\n")
		virtual := ""
		if repo == rs.virtual {
			virtual = repo
		}
		out := docker(t, "run", "--rm", "--network", "host", "-e", "URL="+lb+"/hex/"+repo, "-e", "VIRTUAL="+virtual,
			"-e", "NAME="+p.Name, "-e", "VERSION="+p.Version, image, "sh", "-euc", sums+`
export HEX_HOME=/tmp/hex
dep="{:$NAME, \"== $VERSION\"}" dir=hexpm
if [ -n "$VIRTUAL" ]; then
	curl -fsS -o /tmp/key.pem "$URL/public_key"
	mix hex.repo add "$VIRTUAL" "$URL" --public-key /tmp/key.pem
	dep="{:$NAME, \"== $VERSION\", repo: \"$VIRTUAL\"}" dir=$VIRTUAL
else
	export HEX_MIRROR="$URL"
fi
mkdir -p /tmp/app && cd /tmp/app
printf '%s\n' "defmodule App.MixProject do" "  use Mix.Project" "  def project, do: [app: :app, version: \"0.1.0\", deps: [$dep]]" "end" > mix.exs
mix deps.get >/tmp/get.log 2>&1 || { cat /tmp/get.log >&2; exit 1; }
sums "$HEX_HOME/packages/$dir/$NAME-$VERSION.tar"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		// The API's checksum is the outer checksum: the SHA-256 of the tarball, as the signed registry gives it.
		var v struct {
			Checksum string `json:"checksum"`
		}
		upstreamJSON(t, "https://hex.pm/api/packages/"+p.Name+"/releases/"+p.Version, nil, &v)
		if v.Checksum == "" {
			t.Fatalf("%s %s: no checksum on hex.pm", p.Name, p.Version)
		}
		return v.Checksum
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/tarballs/" + p.Name + "-" + p.Version + ".tar"
		return "/hex/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/packages/" + p.Name
		return "/hex/" + repo + rel, rel
	}
	return f
}

// Puppet: modules from the Puppet Forge, installed with puppet module install. The Forge's API answers on
// forgeapi.puppet.com and serves the files there too.

const puppetForge = "https://forgeapi.puppet.com"

func puppetFormat() *format {
	rs := &repos{}
	f := &format{name: "puppet", cut: []string{"forgeapi.puppet.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + puppetForge + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "puppet-remote-"+run, "puppet", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "puppet-"+run, "puppet") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-puppet:8.10.0", "FROM ruby:3.3-slim@sha256:cda9dadf8f3f78c2e0021dc2932170ddf461ff1269ab96e0f931320a315c7b7c\nRUN gem install -N puppet:8.10.0 && mkdir -p /etc/puppetlabs/puppet\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "URL="+lb+"/puppet/"+repo, "-e", "NAME="+p.Name,
			"-e", "VERSION="+p.Version, image, "sh", "-euc", sums+`
puppet module install "$NAME" --version "$VERSION" --module_repository "$URL" --target-dir /tmp/m >/tmp/install.log 2>&1 ||
	{ cat /tmp/install.log >&2; exit 1; }
grep -q "\"version\": *\"$VERSION\"" "/tmp/m/${NAME#*-}/metadata.json" || { cat /tmp/install.log >&2; exit 1; }
# puppet keeps no copy of the file: the same file again, as its install fetched it.
mkdir /tmp/dl
ruby -rnet/http -e 'File.binwrite(ARGV[1], Net::HTTP.get_response(URI(ARGV[0])).tap { |r| r.value }.body)' \
	"$URL/v3/files/$NAME-$VERSION.tar.gz" "/tmp/dl/$NAME-$VERSION.tar.gz"
sums "/tmp/dl/$NAME-$VERSION.tar.gz"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		var v struct {
			FileSHA256 string `json:"file_sha256"`
		}
		upstreamJSON(t, puppetForge+"/v3/releases/"+p.Name+"-"+p.Version, nil, &v)
		if v.FileSHA256 == "" {
			t.Fatalf("%s %s: no file_sha256 on the Forge", p.Name, p.Version)
		}
		return v.FileSHA256
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/v3/files/" + p.Name + "-" + p.Version + ".tar.gz"
		return "/puppet/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		// The upstream's path has the module in its query: the steps that count requests run one module at a time.
		return "/puppet/" + repo + "/v3/releases?module=" + p.Name, "/v3/releases"
	}
	return f
}

// Chef: cookbooks from the Chef Supermarket, installed with berks. The Supermarket's API answers on
// supermarket.chef.io and redirects downloads to its file storage on S3. It publishes no checksum, so the upstream's
// is the SHA-256 of the tarball fetched from it directly.

const supermarket = "https://supermarket.chef.io"

func chefFormat() *format {
	rs := &repos{}
	f := &format{name: "chef", cut: []string{"supermarket.chef.io", "amazonaws.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + supermarket + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "chef-remote-"+run, "chef", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "chef-"+run, "chef") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		image := clientImage(t, "stashyard-live-berkshelf:8.1.31", "FROM ruby:3.3-bookworm@sha256:20ffbb0a184b19ac2023651efbe8e838240a49339645fe7666fade23d644ae89\nRUN gem install -N berkshelf:8.1.31\n")
		out := docker(t, "run", "--rm", "--network", "host", "-e", "URL="+lb+"/chef/"+repo, "-e", "NAME="+p.Name,
			"-e", "VERSION="+p.Version, image, "sh", "-euc", sums+`
mkdir /tmp/b && cd /tmp/b
printf 'source "%s"\ncookbook "%s", "= %s"\n' "$URL" "$NAME" "$VERSION" > Berksfile
berks install >/tmp/install.log 2>&1 || { cat /tmp/install.log >&2; exit 1; }
grep -qx "  $NAME ($VERSION)" Berksfile.lock || { cat /tmp/install.log Berksfile.lock >&2; exit 1; }
# berks keeps the cookbook unpacked: the same tarball again, from the link the server gives.
file=$(curl -fsS "$URL/api/v1/cookbooks/$NAME/versions/$VERSION" | ruby -rjson -e 'puts JSON.parse(STDIN.read)["file"]')
case $file in "$URL"/*) ;; *) echo "the tarball is not on the server: $file" >&2; exit 1 ;; esac
mkdir /tmp/dl && curl -fsS -o "/tmp/dl/$NAME-$VERSION.tgz" "$file"
sums "/tmp/dl/$NAME-$VERSION.tgz"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		b := upstreamGet(t, supermarket+"/api/v1/cookbooks/"+p.Name+"/versions/"+p.Version+"/download")
		return fmt.Sprintf("%x", sha256.Sum256(b))
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/api/v1/cookbooks/" + p.Name + "/versions/" + p.Version + "/download"
		return "/chef/" + repo + rel, rel
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		// A remote reads a cookbook's versions from the upstream's universe, which it caches.
		return "/chef/" + repo + "/api/v1/cookbooks/" + p.Name, "/universe"
	}
	return f
}

// Bazel: modules from the Bazel Central Registry, fetched with bazel fetch through the server's registry alone (its
// remote proxies the BCR, so Bazel's own modules' dependencies come through it too). A version's source.json gives
// its archive's SHA-256 as its integrity; the archives are on GitHub, which the server caches them from.

const bcr = "https://bcr.bazel.build"

// bcrSource is a version's source.json on the BCR: its archive's URL and the hex SHA-256 its integrity gives.
func bcrSource(t *testing.T, p pkg) (string, string) {
	t.Helper()
	var s struct {
		URL       string `json:"url"`
		Integrity string `json:"integrity"`
	}
	upstreamJSON(t, bcr+"/modules/"+p.Name+"/"+p.Version+"/source.json", nil, &s)
	b64, ok := strings.CutPrefix(s.Integrity, "sha256-")
	sum, err := base64.StdEncoding.DecodeString(b64)
	if !ok || err != nil || len(sum) != sha256.Size || s.URL == "" {
		t.Fatalf("%s %s: source.json has no archive with a SHA-256 integrity: %+v", p.Name, p.Version, s)
	}
	return s.URL, hex.EncodeToString(sum)
}

func bazelFormat() *format {
	rs := &repos{}
	f := &format{name: "bazel", cut: []string{"bcr.bazel.build", "github.com", "githubusercontent.com"}}
	f.remoteJSON = func(pkg) string { return `{"url":"` + bcr + `"}` }
	f.remoteFor = func(t *testing.T, p pkg) string { return rs.add(t, "bazel-remote-"+run, "bazel", f.remoteJSON(p)) }
	f.virtual = func(t *testing.T) string { return rs.virtualRepo(t, "bazel-"+run, "bazel") }
	f.install = func(t *testing.T, repo string, p pkg) []file {
		const image = "gcr.io/bazel-public/bazel:9.0.0@sha256:f8a62228137c2decd2a72d609d6e5fbb8074287ce9b6630dc665a94246abc51a"
		out := docker(t, "run", "--rm", "--network", "host", "--entrypoint", "sh", "-e", "URL="+lb+"/bazel/"+repo,
			"-e", "NAME="+p.Name, "-e", "VERSION="+p.Version, image, "-euc", sums+`
mkdir /tmp/w && cd /tmp/w
printf 'common --registry=%s\n' "$URL" > .bazelrc
# The version asked for, whatever versions Bazel's own modules ask for.
printf 'module(name = "consumer")\nbazel_dep(name = "%s", version = "%s")\nsingle_version_override(module_name = "%s", version = "%s")\n' \
	"$NAME" "$VERSION" "$NAME" "$VERSION" > MODULE.bazel
bazel fetch --repo="@$NAME" >/tmp/fetch.log 2>&1 || { cat /tmp/fetch.log >&2; exit 1; }
grep -q "$URL/modules/$NAME/$VERSION/source.json" MODULE.bazel.lock || { cat MODULE.bazel.lock >&2; exit 1; }
# Bazel keeps the archive unpacked: the same archive again, from the link the server gives.
file=$(curl -fsS "$URL/modules/$NAME/$VERSION/source.json" | sed -n 's/^ *"url": *"\([^"]*\)".*/\1/p')
case $file in "$URL"/files/*) ;; *) echo "the archive is not on the server: $file" >&2; exit 1 ;; esac
mkdir /tmp/dl && curl -fsS -o "/tmp/dl/$(basename "$file")" "$file"
sums "/tmp/dl/$(basename "$file")"`)
		return parseFiles(t, out)
	}
	f.pin = "sha256"
	f.upstreamSum = func(t *testing.T, p pkg) string {
		_, sum := bcrSource(t, p)
		return sum
	}
	f.verify = func(t *testing.T, p pkg, files []file) {
		f.check(t, p, p.Name+" "+p.Version, oneFile(t, p, files).sha256)
	}
	f.fileURL = func(t *testing.T, repo string, p pkg) (string, string) {
		u, _ := bcrSource(t, p)
		rel, err := url.Parse(u)
		if err != nil {
			t.Fatal(err)
		}
		return "/bazel/" + repo + "/files/" + p.Name + "/" + p.Version + "/" + path.Base(rel.Path), rel.Path
	}
	f.metadataURL = func(t *testing.T, repo string, p pkg) (string, string) {
		rel := "/modules/" + p.Name + "/metadata.json"
		return "/bazel/" + repo + rel, rel
	}
	return f
}
