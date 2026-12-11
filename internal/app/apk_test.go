// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bufio"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha1" // #nosec G505 -- apk's own checksums and legacy signatures
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// apkMember writes a gzip member holding a tar; only a package's last section ends the archive.
func apkMember(files [][2]string, end bool) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, f := range files {
		_ = tw.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1])), Format: tar.FormatUSTAR})
		_, _ = tw.Write([]byte(f[1]))
	}
	if end {
		_ = tw.Close()
	} else {
		_ = tw.Flush()
	}
	_ = zw.Close()
	return b.Bytes()
}

// makeAPK builds an unsigned apk package; it returns the package and its Q1 checksum.
func makeAPK(name, version, arch, extra string, pkginfo ...string) ([]byte, string) {
	data := apkMember([][2]string{{"usr/share/" + name + "/README", "hello " + extra}}, true)
	dh := sha256.Sum256(data)
	control := apkMember([][2]string{{".PKGINFO", "pkgname = " + name + "\npkgver = " + version + "\narch = " + arch +
		"\npkgdesc = the " + name + " package\nsize = 10\nlicense = MIT\ndatahash = " + hex.EncodeToString(dh[:]) + "\n" +
		strings.Join(pkginfo, "")}}, false)
	sum := sha1.Sum(control) // #nosec G401 -- apk's checksum
	return append(append([]byte{}, control...), data...), "Q1" + base64.StdEncoding.EncodeToString(sum[:])
}

// readAPKINDEX takes a signed APKINDEX.tar.gz apart: the signature's name and bytes, the signed members, and the
// APKINDEX text.
func readAPKINDEX(t *testing.T, b []byte) (sigName string, sig, signed []byte, index string) {
	t.Helper()
	br := bufio.NewReader(bytes.NewReader(b))
	for member := 0; ; member++ {
		zr, err := gzip.NewReader(br)
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			t.Fatalf("member %d: %v", member, err)
		}
		zr.Multistream(false)
		tr := tar.NewReader(zr)
		for {
			hdr, err := tr.Next()
			if err != nil {
				break
			}
			body, _ := io.ReadAll(tr)
			switch {
			case strings.HasPrefix(hdr.Name, ".SIGN."):
				sigName, sig = hdr.Name, body
			case hdr.Name == "APKINDEX":
				index = string(body)
			}
		}
		_, _ = io.Copy(io.Discard, zr)
		if member == 0 && sigName != "" {
			// The rest of the file is what the signature covers.
			rest, _ := io.ReadAll(br)
			signed = rest
			zr2, err := gzip.NewReader(bytes.NewReader(rest))
			if err != nil {
				t.Fatal(err)
			}
			zr2.Multistream(false)
			tr2 := tar.NewReader(zr2)
			for {
				hdr, err := tr2.Next()
				if err != nil {
					break
				}
				body, _ := io.ReadAll(tr2)
				if hdr.Name == "APKINDEX" {
					index = string(body)
				}
			}
			return
		}
	}
}

// TestApkRepository covers apk repositories on two nodes: uploads, the generated and signed indexes (one key on
// both nodes), downloads (noarch under any architecture), a pass-through remote of a fake signed mirror (packages
// checked against the index), its trusted keys, a virtual repository that merges and re-signs the indexes without
// remote packages named or providing a locally hosted name, and deletes.
func TestApkRepository(t *testing.T) {
	upKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	upPkg, upSum := makeAPK("uppkg", "1.0-r0", "x86_64", "up")
	upHello, helloSum := makeAPK("hello", "9.0-r0", "x86_64", "upstream")
	badPkg, _ := makeAPK("bad", "1.0-r0", "x86_64", "bad")
	index := fmt.Sprintf("C:%s\nP:uppkg\nV:1.0-r0\nA:x86_64\nS:%d\nI:10\nT:up\n\n", upSum, len(upPkg)) +
		fmt.Sprintf("C:%s\nP:hello\nV:9.0-r0\nA:x86_64\nS:%d\nI:10\nT:upstream hello\n\n", helloSum, len(upHello)) +
		fmt.Sprintf("C:%s\nP:bad\nV:1.0-r0\nA:x86_64\nS:%d\nI:10\nT:bad\n\n", upSum, len(badPkg)) + // the wrong checksum
		"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:evil\nV:1.0-r0\nA:x86_64\nS:1\nI:1\nT:evil\np:hello=99\n\n" +
		"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:libfake\nV:1.0-r0\nA:x86_64\nS:1\nI:1\nT:fake\np:faketool=1\n\n" +
		"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:oldie\nV:1.0-r0\nA:x86_64\nS:1\nI:1\nT:old\nr:hello\n\n" +
		"C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:libother\nV:1.0-r0\nA:x86_64\nS:1\nI:1\nT:other\np:so:libtool.so.1=1\n\n"
	body := apkMember([][2]string{{"DESCRIPTION", "upstream"}, {"APKINDEX", index}}, true)
	sum := sha1.Sum(body) // #nosec G401 -- Alpine signs indexes with SHA-1
	sig, _ := rsa.SignPKCS1v15(nil, upKey, crypto.SHA1, sum[:])
	upIndex := append(apkMember([][2]string{{".SIGN.RSA.upstream.rsa.pub", string(sig)}}, false), body...)
	der, _ := x509.MarshalPKIXPublicKey(&upKey.PublicKey)
	upPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	var pkgHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/alpine/v3.20/main/x86_64/APKINDEX.tar.gz":
			_, _ = w.Write(upIndex)
		case "/alpine/v3.20/main/x86_64/uppkg-1.0-r0.apk":
			pkgHits.Add(1)
			_, _ = w.Write(upPkg)
		case "/alpine/v3.20/main/x86_64/hello-9.0-r0.apk":
			_, _ = w.Write(upHello)
		case "/alpine/v3.20/main/x86_64/bad-1.0-r0.apk":
			_, _ = w.Write(badPkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"apk-local","format":"apk","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"apk-remote","format":"apk","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`/alpine"}}`)
	createRepo(t, a, `{"name":"alpine","format":"apk","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["apk-local","apk-remote"],"defaultDeploy":"apk-local"}}`)

	// Uploads through the virtual repository to its deploy target.
	hello, localSum := makeAPK("hello", "1.0-r0", "x86_64", "local")
	upload := a + "/apk/alpine/v3.20/main/hello.apk"
	mustDo(t, 401, "PUT", upload, string(hello), nil)
	mustDo(t, 201, "PUT", upload, string(hello), admin)
	mustDo(t, 201, "PUT", upload, string(hello), admin) // the same package again
	changed, _ := makeAPK("hello", "1.0-r0", "x86_64", "changed")
	mustDo(t, 409, "PUT", upload, string(changed), admin)
	mustDo(t, 400, "PUT", upload, "not a package", admin)
	tool, _ := makeAPK("tool", "2.0-r1", "noarch", "", "provides = so:libtool.so.1=1\n", "provides = faketool=1\n")
	mustDo(t, 201, "PUT", a+"/apk/apk-local/v3.20/main/tool.apk", string(tool), admin)
	mustDo(t, 405, "PUT", a+"/apk/apk-remote/v3.20/main/x.apk", string(hello), admin)

	// One key on both nodes; the index verifies with it and lists the packages (noarch under every architecture).
	keyURL := "/apk/apk-local/keys/stashyard-apk-local.rsa.pub"
	key := mustDo(t, 200, "GET", a+keyURL, "", nil).body
	if !bytes.Equal(key, mustDo(t, 200, "GET", b+keyURL, "", nil).body) {
		t.Fatal("the signing key differs between nodes")
	}
	mustDo(t, 404, "GET", a+"/apk/apk-local/keys/other.rsa.pub", "", nil)
	block, _ := pem.Decode(key)
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	verify := func(name string, b []byte, k *rsa.PublicKey) string {
		t.Helper()
		sigName, sig, signed, idx := readAPKINDEX(t, b)
		if sigName != ".SIGN.RSA256."+name {
			t.Fatalf("signature %q", sigName)
		}
		s := sha256.Sum256(signed)
		if err := rsa.VerifyPKCS1v15(k, crypto.SHA256, s[:], sig); err != nil {
			t.Fatalf("index signature: %v", err)
		}
		return idx
	}
	idx := verify("stashyard-apk-local.rsa.pub", mustDo(t, 200, "GET", b+"/apk/apk-local/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil).body, pub.(*rsa.PublicKey))
	if !strings.Contains(idx, "C:"+localSum+"\nP:hello\nV:1.0-r0\n") || !strings.Contains(idx, "P:tool\n") {
		t.Errorf("x86_64 index = %s", idx)
	}
	aarch := verify("stashyard-apk-local.rsa.pub", mustDo(t, 200, "GET", a+"/apk/apk-local/v3.20/main/aarch64/APKINDEX.tar.gz", "", nil).body, pub.(*rsa.PublicKey))
	if strings.Contains(aarch, "P:hello\n") || !strings.Contains(aarch, "P:tool\n") {
		t.Errorf("aarch64 index = %s", aarch)
	}
	mustDo(t, 404, "GET", a+"/apk/apk-local/v3.20/APKINDEX.tar.gz", "", nil)

	// Downloads.
	if r := mustDo(t, 200, "GET", b+"/apk/alpine/v3.20/main/x86_64/hello-1.0-r0.apk", "", nil); !bytes.Equal(r.body, hello) {
		t.Error("package differs")
	}
	if r := mustDo(t, 200, "GET", b+"/apk/apk-local/v3.20/main/aarch64/tool-2.0-r1.apk", "", nil); !bytes.Equal(r.body, tool) {
		t.Error("noarch package differs")
	}

	// The remote passes the upstream's index through and checks packages against it.
	if r := mustDo(t, 200, "GET", b+"/apk/apk-remote/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil); !bytes.Equal(r.body, upIndex) {
		t.Error("remote index differs from the upstream's")
	}
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/apk/apk-remote/v3.20/main/x86_64/uppkg-1.0-r0.apk", "", nil); !bytes.Equal(r.body, upPkg) {
			t.Error("remote package differs")
		}
	}
	if pkgHits.Load() != 1 {
		t.Errorf("upstream package fetched %d times", pkgHits.Load())
	}
	mustDo(t, 502, "GET", a+"/apk/apk-remote/v3.20/main/x86_64/bad-1.0-r0.apk", "", nil) // not what the index says
	mustDo(t, 404, "GET", a+"/apk/apk-remote/keys/stashyard-apk-remote.rsa.pub", "", nil)

	// A virtual repository re-signs a plain-http upstream's index only with trusted keys to check it.
	mustDo(t, 400, "GET", a+"/apk/alpine/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil)
	mustDo(t, 401, "PUT", a+"/apk/apk-remote/trusted/upstream.rsa.pub", string(upPEM), nil)
	mustDo(t, 400, "PUT", a+"/apk/apk-remote/trusted/upstream.rsa.pub", "not a key", admin)
	mustDo(t, 400, "PUT", a+"/apk/apk-remote/trusted/bad name", string(upPEM), admin)
	mustDo(t, 405, "PUT", a+"/apk/apk-local/trusted/upstream.rsa.pub", string(upPEM), admin)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	oder, _ := x509.MarshalPKIXPublicKey(&other.PublicKey)
	mustDo(t, 204, "PUT", a+"/apk/apk-remote/trusted/upstream.rsa.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: oder})), admin)
	mustDo(t, 502, "GET", b+"/apk/apk-remote/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil) // signed by another key
	mustDo(t, 204, "PUT", a+"/apk/apk-remote/trusted/upstream.rsa.pub", string(upPEM), admin)

	vkey := mustDo(t, 200, "GET", b+"/apk/alpine/keys/stashyard-alpine.rsa.pub", "", nil).body
	vblock, _ := pem.Decode(vkey)
	vpub, _ := x509.ParsePKIXPublicKey(vblock.Bytes)
	vb := mustDo(t, 200, "GET", b+"/apk/alpine/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil).body
	if !bytes.Equal(vb, mustDo(t, 200, "GET", a+"/apk/alpine/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil).body) {
		t.Error("virtual index differs between nodes")
	}
	vidx := verify("stashyard-alpine.rsa.pub", vb, vpub.(*rsa.PublicKey))
	if !strings.Contains(vidx, "P:hello\nV:1.0-r0\n") || !strings.Contains(vidx, "P:uppkg\n") ||
		strings.Contains(vidx, "V:9.0-r0") || strings.Contains(vidx, "P:evil") || strings.Contains(vidx, "P:libfake") ||
		strings.Contains(vidx, "P:oldie") || !strings.Contains(vidx, "P:libother") {
		t.Errorf("virtual index (the upstream's hello, and what provides or replaces hello or faketool, must not appear; "+
			"a so: provide hides nothing) = %s", vidx)
	}
	if r := mustDo(t, 200, "GET", a+"/apk/alpine/v3.20/main/x86_64/uppkg-1.0-r0.apk", "", nil); !bytes.Equal(r.body, upPkg) {
		t.Error("virtual package from the remote differs")
	}
	mustDo(t, 404, "GET", a+"/apk/alpine/v3.20/main/x86_64/hello-9.0-r0.apk", "", nil) // hosted locally
	mustDo(t, 200, "GET", a+"/apk/apk-remote/v3.20/main/x86_64/hello-9.0-r0.apk", "", nil)

	// Delete.
	mustDo(t, 401, "DELETE", a+"/apk/alpine/v3.20/main/x86_64/hello-1.0-r0.apk", "", nil)
	mustDo(t, 204, "DELETE", a+"/apk/alpine/v3.20/main/x86_64/hello-1.0-r0.apk", "", admin)
	mustDo(t, 404, "GET", b+"/apk/apk-local/v3.20/main/x86_64/hello-1.0-r0.apk", "", nil)
	idx = verify("stashyard-apk-local.rsa.pub", mustDo(t, 200, "GET", b+"/apk/apk-local/v3.20/main/x86_64/APKINDEX.tar.gz", "", nil).body, pub.(*rsa.PublicKey))
	if strings.Contains(idx, "P:hello\n") {
		t.Errorf("index after delete = %s", idx)
	}
}

// TestApkRemoteRecheck covers a remote whose upstream changes: a package cached unverified is checked once an index
// lists it (and refused if it does not match), and an index that fails the trusted keys never replaces the last
// good one.
func TestApkRemoteRecheck(t *testing.T) {
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	signed := func(k *rsa.PrivateKey, index string) []byte {
		body := apkMember([][2]string{{"APKINDEX", index}}, true)
		sum := sha1.Sum(body) // #nosec G401 -- Alpine signs indexes with SHA-1
		sig, _ := rsa.SignPKCS1v15(nil, k, crypto.SHA1, sum[:])
		return append(apkMember([][2]string{{".SIGN.RSA.up.rsa.pub", string(sig)}}, false), body...)
	}
	late, _ := makeAPK("late", "1.0-r0", "x86_64", "late")
	good := signed(key, "")
	var index atomic.Pointer[[]byte]
	index.Store(&good)
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v3.20/main/x86_64/APKINDEX.tar.gz":
			_, _ = w.Write(*index.Load())
		case "/v3.20/main/x86_64/late-1.0-r0.apk":
			_, _ = w.Write(late)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"apk-up","format":"apk","kind":"remote","anonymousRead":true,"remote":{"url":"`+up.URL+`","metadataTTL":"1s"}}`)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	mustDo(t, 204, "PUT", a+"/apk/apk-up/trusted/up.rsa.pub", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})), admin)

	pkg := a + "/apk/apk-up/v3.20/main/x86_64/late-1.0-r0.apk"
	mustDo(t, 200, "GET", pkg, "", nil) // not listed: cached unverified
	listed := signed(key, fmt.Sprintf("C:Q1AAAAAAAAAAAAAAAAAAAAAAAAAAA=\nP:late\nV:1.0-r0\nA:x86_64\nS:%d\nI:1\nT:late\n\n", len(late)))
	index.Store(&listed)
	time.Sleep(1100 * time.Millisecond)
	mustDo(t, 502, "GET", pkg, "", nil) // listed now, with another checksum: the unverified copy is not served

	idxURL := a + "/apk/apk-up/v3.20/main/x86_64/APKINDEX.tar.gz"
	before := mustDo(t, 200, "GET", idxURL, "", nil).body
	forged := signed(other, "P:evil\nV:1.0-r0\n\n")
	index.Store(&forged)
	time.Sleep(1100 * time.Millisecond)
	if r := mustDo(t, 200, "GET", idxURL, "", nil); !bytes.Equal(r.body, before) {
		t.Error("an index signed by an untrusted key replaced the last good one")
	}
}
