// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"
	"github.com/ProtonMail/go-crypto/openpgp/clearsign"
)

// makeDeb builds a Debian package as dpkg-deb does: an ar archive of debian-binary, control.tar.gz and data.tar.gz.
func makeDeb(t *testing.T, pkg, version, arch, extra string, fields ...string) []byte {
	t.Helper()
	tgzOf := func(name, body string) string {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		tw := tar.NewWriter(zw)
		_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
		_, _ = tw.Write([]byte(body))
		_ = tw.Close()
		_ = zw.Close()
		return buf.String()
	}
	control := "Package: " + pkg + "\nVersion: " + version + "\nArchitecture: " + arch +
		"\nMaintainer: Owner <owner@example.com>\nDescription: the " + pkg + " package\n" + strings.Join(fields, "")
	var b bytes.Buffer
	b.WriteString("!<arch>\n")
	for _, m := range [][2]string{{"debian-binary", "2.0\n"}, {"control.tar.gz", tgzOf("./control", control)},
		{"data.tar.gz", tgzOf("./usr/share/doc/"+pkg+"/README", "hello "+extra)}} {
		fmt.Fprintf(&b, "%-16s%-12s%-6s%-6s%-8s%-10d`\n", m[0], "0", "0", "0", "100644", len(m[1]))
		b.WriteString(m[1])
		if len(m[1])%2 == 1 {
			b.WriteByte('\n')
		}
	}
	return b.Bytes()
}

func gunzipString(t *testing.T, b []byte) string {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatal(err)
	}
	return string(out)
}

// verifyRelease checks an InRelease against a key and returns the Release's SHA256 list.
func verifyRelease(t *testing.T, inRelease, key []byte) map[string]string {
	t.Helper()
	ring, err := openpgp.ReadKeyRing(bytes.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	block, _ := clearsign.Decode(inRelease)
	if block == nil {
		t.Fatalf("InRelease is not clearsigned: %s", inRelease)
	}
	if _, err := block.VerifySignature(ring, nil); err != nil {
		t.Fatalf("InRelease does not verify: %v", err)
	}
	sums := map[string]string{}
	inSHA := false
	sc := bufio.NewScanner(bytes.NewReader(block.Plaintext))
	for sc.Scan() {
		line := sc.Text()
		if !strings.HasPrefix(line, " ") {
			inSHA = line == "SHA256:"
			continue
		}
		if f := strings.Fields(line); inSHA && len(f) == 3 {
			sums[f[2]] = f[0]
		}
	}
	return sums
}

func sha256Hex(b []byte) string { s := sha256.Sum256(b); return hex.EncodeToString(s[:]) }

// TestAptRepository covers apt repositories on two nodes: uploads to distributions and components, the generated
// and signed indexes (the same bytes on both nodes), downloads, a pass-through remote of a fake signed archive
// (index files checked against its Release, pool files fetched once across nodes), its trusted keyring, a virtual
// repository that merges and re-signs the indexes without remote versions of locally hosted packages, and deletes.
func TestAptRepository(t *testing.T) {
	upKey, err := openpgp.NewEntity("Upstream archive", "", "", nil)
	if err != nil {
		t.Fatal(err)
	}
	upDeb, upHello := makeDeb(t, "updeb", "1.0", "amd64", "up"), makeDeb(t, "hello", "9.0", "amd64", "upstream")
	upPackages := func() []byte {
		var b bytes.Buffer
		for _, d := range []struct {
			name, version, file string
			body                []byte
		}{{"updeb", "1.0", "pool/main/u/updeb/updeb_1.0_amd64.deb", upDeb}, {"hello", "9.0", "pool/main/h/hello/hello_9.0_amd64.deb", upHello},
			{"bad", "1.0", "pool/main/b/bad/bad_1.0_amd64.deb", upDeb}} {
			fmt.Fprintf(&b, "Package: %s\nVersion: %s\nArchitecture: amd64\nFilename: %s\nSize: %d\nSHA256: %s\n\n",
				d.name, d.version, d.file, len(d.body), sha256Hex(d.body))
		}
		// A package that provides a locally hosted name must not reach the virtual repository's index either.
		fmt.Fprintf(&b, "Package: evil\nVersion: 1.0\nArchitecture: amd64\nProvides: hello (= 99)\nFilename: pool/main/e/evil/evil_1.0_amd64.deb\nSize: 1\nSHA256: %s\n\n",
			sha256Hex([]byte("x")))
		// Nor one that provides what a local package provides (a plain virtual package name).
		fmt.Fprintf(&b, "Package: fakeprov\nVersion: 1.0\nArchitecture: amd64\nProvides: faketool\nFilename: pool/main/f/fakeprov/fakeprov_1.0_amd64.deb\nSize: 1\nSHA256: %s\n\n",
			sha256Hex([]byte("x")))
		var z bytes.Buffer
		zw := gzip.NewWriter(&z)
		_, _ = zw.Write(b.Bytes())
		_ = zw.Close()
		return z.Bytes()
	}()
	release := fmt.Sprintf("Origin: Upstream\nSuite: stable\nCodename: stable\nDate: Sat, 09 Nov 2026 10:00:00 UTC\n"+
		"Architectures: amd64\nComponents: main\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n", sha256Hex(upPackages), len(upPackages))
	var inRelease bytes.Buffer
	cw, _ := clearsign.Encode(&inRelease, upKey.PrivateKey, nil)
	_, _ = cw.Write([]byte(release))
	_ = cw.Close()
	var armoredUpKey bytes.Buffer
	aw, _ := armor.Encode(&armoredUpKey, openpgp.PublicKeyType, nil)
	_ = upKey.Serialize(aw)
	_ = aw.Close()
	var poolHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/debian/dists/stable/InRelease":
			_, _ = w.Write(inRelease.Bytes())
		case "/debian/dists/stable/main/binary-amd64/Packages.gz":
			_, _ = w.Write(upPackages)
		case "/debian/pool/main/u/updeb/updeb_1.0_amd64.deb":
			poolHits.Add(1)
			_, _ = w.Write(upDeb)
		case "/debian/pool/main/h/hello/hello_9.0_amd64.deb":
			_, _ = w.Write(upHello)
		case "/debian/pool/main/x/extra/extra_1.0_amd64.deb":
			_, _ = w.Write(upDeb)
		case "/debian/pool/main/b/bad/bad_1.0_amd64.deb":
			// Binary bytes (not taken for a rate-limit page) that are not the file the Packages file lists.
			w.Header().Set("Content-Type", "application/octet-stream")
			_, _ = w.Write([]byte("\x00\x01 not what the Packages file lists"))
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"apt-local","format":"apt","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"apt-remote","format":"apt","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`/debian"}}`)
	createRepo(t, a, `{"name":"apt","format":"apt","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["apt-local","apt-remote"],"defaultDeploy":"apt-local"}}`)

	// Uploads through the virtual repository to its deploy target.
	hello := makeDeb(t, "hello", "1.0", "amd64", "local")
	upload := a + "/apt/apt/upload/stable/main/hello_1.0_amd64.deb"
	mustDo(t, 401, "PUT", upload, string(hello), nil)
	mustDo(t, 201, "PUT", upload, string(hello), admin)
	mustDo(t, 201, "PUT", upload, string(hello), admin) // the same package again
	mustDo(t, 409, "PUT", upload, string(makeDeb(t, "hello", "1.0", "amd64", "changed")), admin)
	mustDo(t, 400, "PUT", upload, "not a package", admin)
	mustDo(t, 201, "PUT", a+"/apt/apt-local/upload/testing/main/hello.deb", string(hello), admin) // another distribution
	mustDo(t, 201, "PUT", a+"/apt/apt-local/upload/stable/contrib/tool.deb", string(makeDeb(t, "tool", "2:0.5", "all", "", "Provides: faketool\n")), admin)
	mustDo(t, 405, "PUT", a+"/apt/apt-remote/upload/stable/main/x.deb", string(hello), admin)

	// The signing key and the generated files are the same on both nodes, and verify.
	key := mustDo(t, 200, "GET", a+"/apt/apt-local/key.gpg", "", nil).body
	if !bytes.Equal(key, mustDo(t, 200, "GET", b+"/apt/apt-local/key.gpg", "", nil).body) {
		t.Fatal("the signing key differs between nodes")
	}
	if r := mustDo(t, 200, "GET", b+"/apt/apt-local/key.asc", "", nil); !strings.Contains(string(r.body), "PGP PUBLIC KEY BLOCK") {
		t.Errorf("key.asc = %s", r.body)
	}
	mustDo(t, 404, "GET", a+"/apt/apt-remote/key.gpg", "", nil)
	in := mustDo(t, 200, "GET", a+"/apt/apt-local/dists/stable/InRelease", "", nil)
	if r := mustDo(t, 200, "GET", b+"/apt/apt-local/dists/stable/InRelease", "", nil); !bytes.Equal(r.body, in.body) {
		t.Error("InRelease differs between nodes")
	}
	if r := do(t, "GET", b+"/apt/apt-local/dists/stable/InRelease", nil, map[string]string{"If-None-Match": in.hdr.Get("ETag")}); r.code != 304 {
		t.Errorf("revalidation = %d", r.code)
	}
	sums := verifyRelease(t, in.body, key)
	pk := mustDo(t, 200, "GET", b+"/apt/apt-local/dists/stable/main/binary-amd64/Packages.gz", "", nil).body
	if sums["main/binary-amd64/Packages.gz"] != sha256Hex(pk) {
		t.Errorf("Packages.gz is not the one the Release lists: %v", sums)
	}
	pkText := gunzipString(t, pk)
	if !strings.Contains(pkText, "Package: hello\nVersion: 1.0\n") || !strings.Contains(pkText, "Filename: pool/main/h/hello/hello_1.0_amd64.deb\n") ||
		!strings.Contains(pkText, "SHA256: "+sha256Hex(hello)+"\n") || strings.Contains(pkText, "tool") {
		t.Errorf("main amd64 Packages = %s", pkText)
	}
	for _, p := range []string{"contrib/binary-amd64/Packages.gz", "contrib/binary-arm64/Packages.gz"} {
		if !strings.Contains(gunzipString(t, mustDo(t, 200, "GET", a+"/apt/apt-local/dists/stable/"+p, "", nil).body), "Package: tool\n") {
			t.Errorf("%s lacks the Architecture: all package", p)
		}
	}
	rel := mustDo(t, 200, "GET", a+"/apt/apt-local/dists/stable/Release", "", nil).body
	sig := mustDo(t, 200, "GET", a+"/apt/apt-local/dists/stable/Release.gpg", "", nil).body
	ring, _ := openpgp.ReadKeyRing(bytes.NewReader(key))
	if _, err := openpgp.CheckArmoredDetachedSignature(ring, bytes.NewReader(rel), bytes.NewReader(sig), nil); err != nil {
		t.Errorf("Release.gpg: %v", err)
	}
	if !strings.Contains(gunzipString(t, mustDo(t, 200, "GET", a+"/apt/apt-local/dists/testing/main/binary-amd64/Packages.gz", "", nil).body), "Package: hello\n") {
		t.Error("the package is not in its second distribution")
	}
	mustDo(t, 404, "GET", a+"/apt/apt-local/dists/stable/main/binary-amd64/Packages.xz", "", nil)

	// Downloads.
	if r := mustDo(t, 200, "GET", b+"/apt/apt/pool/main/h/hello/hello_1.0_amd64.deb", "", nil); !bytes.Equal(r.body, hello) {
		t.Error("package differs")
	}

	// The remote passes the upstream's files through, checked against its Release.
	if r := mustDo(t, 200, "GET", b+"/apt/apt-remote/dists/stable/InRelease", "", nil); !bytes.Equal(r.body, inRelease.Bytes()) {
		t.Error("remote InRelease differs from the upstream's")
	}
	if r := mustDo(t, 200, "GET", b+"/apt/apt-remote/dists/stable/main/binary-amd64/Packages.gz", "", nil); !bytes.Equal(r.body, upPackages) {
		t.Error("remote Packages.gz differs from the upstream's")
	}
	mustDo(t, 404, "GET", b+"/apt/apt-remote/dists/stable/main/binary-arm64/Packages.gz", "", nil) // not in the Release
	// by-hash files are served from the file the Release lists with that SHA-256.
	if r := mustDo(t, 200, "GET", a+"/apt/apt-remote/dists/stable/main/binary-amd64/by-hash/SHA256/"+sha256Hex(upPackages), "", nil); !bytes.Equal(r.body, upPackages) {
		t.Error("by-hash Packages.gz differs")
	}
	mustDo(t, 404, "GET", a+"/apt/apt-remote/dists/stable/main/binary-amd64/by-hash/SHA256/"+sha256Hex([]byte("old")), "", nil)
	// A pool file that does not match the Packages file is refused, and not kept.
	mustDo(t, 502, "GET", a+"/apt/apt-remote/pool/main/b/bad/bad_1.0_amd64.deb", "", nil)
	mustDo(t, 502, "GET", b+"/apt/apt-remote/pool/main/b/bad/bad_1.0_amd64.deb", "", nil)
	// A pool file no Packages file lists is served (cached for the metadata TTL only, unverified).
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/apt/apt-remote/pool/main/x/extra/extra_1.0_amd64.deb", "", nil); !bytes.Equal(r.body, upDeb) {
			t.Error("unlisted pool file differs")
		}
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/apt/apt-remote/pool/main/u/updeb/updeb_1.0_amd64.deb", "", nil); !bytes.Equal(r.body, upDeb) {
			t.Error("remote package differs")
		}
	}
	if poolHits.Load() != 1 {
		t.Errorf("upstream package fetched %d times", poolHits.Load())
	}

	// A virtual repository re-signs a plain-http upstream's indexes only with a trusted keyring to check them.
	mustDo(t, 400, "GET", a+"/apt/apt/dists/stable/InRelease", "", nil)
	mustDo(t, 401, "PUT", a+"/apt/apt-remote/trusted.gpg", armoredUpKey.String(), nil)
	mustDo(t, 400, "PUT", a+"/apt/apt-remote/trusted.gpg", "not a key", admin)
	mustDo(t, 405, "PUT", a+"/apt/apt-local/trusted.gpg", armoredUpKey.String(), admin)
	other, _ := openpgp.NewEntity("Someone else", "", "", nil)
	var otherKey bytes.Buffer
	_ = other.Serialize(&otherKey)
	mustDo(t, 204, "PUT", a+"/apt/apt-remote/trusted.gpg", otherKey.String(), admin)
	mustDo(t, 502, "GET", b+"/apt/apt-remote/dists/stable/InRelease", "", nil) // signed by a key it does not trust
	mustDo(t, 204, "PUT", a+"/apt/apt-remote/trusted.gpg", armoredUpKey.String(), admin)

	vkey := mustDo(t, 200, "GET", b+"/apt/apt/key.gpg", "", nil).body
	if bytes.Equal(vkey, key) {
		t.Error("the virtual repository has the local repository's key")
	}
	vin := mustDo(t, 200, "GET", b+"/apt/apt/dists/stable/InRelease", "", nil)
	if r := mustDo(t, 200, "GET", a+"/apt/apt/dists/stable/InRelease", "", nil); !bytes.Equal(r.body, vin.body) {
		t.Error("virtual InRelease differs between nodes")
	}
	vsums := verifyRelease(t, vin.body, vkey)
	vpk := mustDo(t, 200, "GET", a+"/apt/apt/dists/stable/main/binary-amd64/Packages.gz", "", nil).body
	if vsums["main/binary-amd64/Packages.gz"] != sha256Hex(vpk) {
		t.Errorf("virtual Packages.gz is not the one its Release lists: %v", vsums)
	}
	vText := gunzipString(t, vpk)
	if !strings.Contains(vText, "Package: hello\nVersion: 1.0\n") || !strings.Contains(vText, "Package: updeb\n") || strings.Contains(vText, "Version: 9.0") ||
		strings.Contains(vText, "Package: evil") || strings.Contains(vText, "Package: fakeprov") {
		t.Errorf("virtual Packages (the upstream's hello 9.0 must not appear) = %s", vText)
	}
	if r := mustDo(t, 200, "GET", a+"/apt/apt/pool/main/u/updeb/updeb_1.0_amd64.deb", "", nil); !bytes.Equal(r.body, upDeb) {
		t.Error("virtual package from the remote differs")
	}
	mustDo(t, 404, "GET", a+"/apt/apt/pool/main/h/hello/hello_9.0_amd64.deb", "", nil) // hosted locally
	mustDo(t, 200, "GET", a+"/apt/apt-remote/pool/main/h/hello/hello_9.0_amd64.deb", "", nil)

	// Delete removes the package from every distribution; the Release date never goes back, nor past the current time.
	releaseDate := func() time.Time {
		t.Helper()
		rel := string(mustDo(t, 200, "GET", b+"/apt/apt-local/dists/stable/Release", "", nil).body)
		_, rest, _ := strings.Cut(rel, "\nDate: ")
		line, _, _ := strings.Cut(rest, "\n")
		d, err := time.Parse("Mon, 02 Jan 2006 15:04:05 UTC", line)
		if err != nil {
			t.Fatalf("Release date %q: %v", line, err)
		}
		return d
	}
	before := releaseDate()
	mustDo(t, 401, "DELETE", a+"/apt/apt/pool/main/h/hello/hello_1.0_amd64.deb", "", nil)
	mustDo(t, 204, "DELETE", a+"/apt/apt/pool/main/h/hello/hello_1.0_amd64.deb", "", admin)
	mustDo(t, 404, "GET", b+"/apt/apt-local/pool/main/h/hello/hello_1.0_amd64.deb", "", nil)
	for _, d := range []string{"stable", "testing"} {
		if strings.Contains(gunzipString(t, mustDo(t, 200, "GET", b+"/apt/apt-local/dists/"+d+"/main/binary-amd64/Packages.gz", "", nil).body), "hello") {
			t.Errorf("%s still lists the deleted package", d)
		}
	}
	mustDo(t, 404, "DELETE", a+"/apt/apt-local/pool/main/h/hello/hello_1.0_amd64.deb", "", admin)
	if after := releaseDate(); after.Before(before) || after.After(time.Now()) {
		t.Errorf("Release date went from %v to %v after a delete (now %v)", before, after, time.Now())
	}
}
