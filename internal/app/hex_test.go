// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	hexfmt "github.com/infinitedepo/stashyard/internal/formats/hex"
)

// hexTarball builds a package tarball as mix hex.build does (format 3, the legacy requirements form mix writes).
func hexTarball(t *testing.T, name, version string, deps map[string]string, extra string) []byte {
	t.Helper()
	var reqs []string
	for _, d := range slices.Sorted(func(yield func(string) bool) {
		for k := range deps {
			if !yield(k) {
				return
			}
		}
	}) {
		reqs = append(reqs, fmt.Sprintf(`[{<<"app">>,<<"%s">>},{<<"name">>,<<"%s">>},{<<"optional">>,false},`+
			`{<<"repository">>,<<"hexpm">>},{<<"requirement">>,<<"%s">>}]`, d, d, deps[d]))
	}
	metadata := fmt.Sprintf("{<<\"name\">>,<<\"%s\">>}.\n{<<\"version\">>,<<\"%s\">>}.\n{<<\"description\">>,<<\"%s\">>}.\n"+
		"{<<\"requirements\">>,[%s]}.\n", name, version, extra, strings.Join(reqs, ","))
	var contents bytes.Buffer
	zw := gzip.NewWriter(&contents)
	tw := tar.NewWriter(zw)
	_ = tw.WriteHeader(&tar.Header{Name: "lib/x.ex", Mode: 0o644, Size: int64(len(extra))})
	_, _ = tw.Write([]byte(extra))
	_ = tw.Close()
	_ = zw.Close()
	inner := sha256.Sum256(append([]byte("3"+metadata), contents.Bytes()...))
	var b bytes.Buffer
	ow := tar.NewWriter(&b)
	for _, f := range [][2]string{{"VERSION", "3"}, {"CHECKSUM", strings.ToUpper(hex.EncodeToString(inner[:]))},
		{"metadata.config", metadata}, {"contents.tar.gz", contents.String()}} {
		_ = ow.WriteHeader(&tar.Header{Name: f[0], Mode: 0o644, Size: int64(len(f[1]))})
		_, _ = ow.Write([]byte(f[1]))
	}
	_ = ow.Close()
	return b.Bytes()
}

// signHex makes a registry resource: the payload in a Signed envelope, signed with k, gzipped.
func signHex(t *testing.T, k *rsa.PrivateKey, payload []byte) []byte {
	t.Helper()
	d := sha512.Sum512(payload)
	sig, err := rsa.SignPKCS1v15(nil, k, crypto.SHA512, d[:])
	if err != nil {
		t.Fatal(err)
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write((&hexfmt.Signed{Payload: payload, Signature: sig}).Encode())
	_ = zw.Close()
	return b.Bytes()
}

// openHex checks a registry resource with the PEM key and returns its payload.
func openHex(t *testing.T, b, keyPEM []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(keyPEM)
	if block == nil {
		t.Fatalf("not a PEM key: %q", keyPEM)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("not gzipped: %v", err)
	}
	plain, _ := io.ReadAll(zr)
	s, err := hexfmt.DecodeSigned(plain)
	if err != nil {
		t.Fatal(err)
	}
	d := sha512.Sum512(s.Payload)
	if err := rsa.VerifyPKCS1v15(pub.(*rsa.PublicKey), crypto.SHA512, d[:], s.Signature); err != nil {
		t.Fatalf("the resource does not verify: %v", err)
	}
	return s.Payload
}

// etfMap encodes a map of binaries as an Erlang term, as mix sends API bodies.
func etfMap(kv map[string]string) []byte {
	b := []byte{131, 116}
	b = binary.BigEndian.AppendUint32(b, uint32(len(kv)))
	for _, k := range slices.Sorted(func(yield func(string) bool) {
		for k := range kv {
			if !yield(k) {
				return
			}
		}
	}) {
		for _, s := range []string{k, kv[k]} {
			b = append(b, 109)
			b = binary.BigEndian.AppendUint32(b, uint32(len(s)))
			b = append(b, s...)
		}
	}
	return b
}

// TestHexRepository covers publishing through the Hex API (as mix sends it: a bare key, Erlang terms), signed
// registry resources of local and virtual repositories, a remote that passes the upstream's signed resources, key
// lists and freshness header through unchanged and checks them against a trusted key once one is set, tarballs
// fetched once and checked against the upstream's checksums, dependency confusion, a path-limited reader,
// retirement and revert.
func TestHexRepository(t *testing.T) {
	upKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	upDER, _ := x509.MarshalPKIXPublicKey(&upKey.PublicKey)
	upPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: upDER})
	jason := hexTarball(t, "jason", "1.4.0", nil, "upstream")
	jasonSum := sha256.Sum256(jason)
	jasonInner := func() []byte {
		tr := tar.NewReader(bytes.NewReader(jason))
		for {
			hdr, _ := tr.Next()
			if hdr.Name == "CHECKSUM" {
				b, _ := io.ReadAll(tr)
				d, _ := hex.DecodeString(string(b))
				return d
			}
		}
	}()
	pkg := func(name string, rels ...hexfmt.Release) []byte {
		return signHex(t, upKey, (&hexfmt.Package{Name: name, Repository: "hexpm", Releases: rels}).Encode())
	}
	jasonPkg := pkg("jason", hexfmt.Release{Version: "1.4.0", InnerChecksum: jasonInner, OuterChecksum: jasonSum[:]})
	badPkg := pkg("bad", hexfmt.Release{Version: "1.0.0", InnerChecksum: jasonInner, OuterChecksum: make([]byte, 32)})
	// The upstream also has corp_web, which the local repository hosts: never offered through the virtual one.
	corpPkg := pkg("corp_web", hexfmt.Release{Version: "9.9.9", InnerChecksum: jasonInner, OuterChecksum: jasonSum[:]})
	versions := signHex(t, upKey, (&hexfmt.Versions{Repository: "hexpm", Packages: []hexfmt.VersionedPackage{
		{Name: "corp_web", Versions: []string{"9.9.9"}}, {Name: "jason", Versions: []string{"1.4.0"}}}}).Encode())
	names := signHex(t, upKey, (&hexfmt.Names{Repository: "hexpm", Packages: []hexfmt.NamedPackage{{Name: "corp_web"}, {Name: "jason"}}}).Encode())
	var hits atomic.Int32
	tampered := atomic.Bool{}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Hex-Freshness", "expires=1; key=00; sig=upstream")
		switch r.URL.Path {
		case "/public_key":
			_, _ = w.Write(upPEM)
		case "/keys/signing", "/keys/intermediate":
			_, _ = w.Write([]byte("key list " + r.URL.Path))
		case "/names":
			_, _ = w.Write(names)
		case "/versions":
			_, _ = w.Write(versions)
		case "/packages/jason":
			if tampered.Load() {
				_, _ = w.Write(signHex(t, upKey, (&hexfmt.Package{Name: "jason", Repository: "hexpm"}).Encode()[1:]))
				return
			}
			_, _ = w.Write(jasonPkg)
		case "/packages/bad":
			_, _ = w.Write(badPkg)
		case "/packages/corp_web":
			_, _ = w.Write(corpPkg)
		case "/packages/replayed":
			// Signed with the upstream's key, but for another repository (one of hex.pm's organizations, say).
			_, _ = w.Write(signHex(t, upKey, (&hexfmt.Package{Name: "replayed", Repository: "hexpm:acme"}).Encode()))
		case "/packages/swapped":
			_, _ = w.Write(jasonPkg) // another package's resource
		case "/tarballs/jason-1.4.0.tar", "/tarballs/bad-1.0.0.tar", "/tarballs/corp_web-9.9.9.tar":
			hits.Add(1)
			_, _ = w.Write(jason)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	n := cluster(t, 1)[0]
	u := n.url
	createRepo(t, u, `{"name":"hex-local","format":"hex","kind":"local"}`)
	createRepo(t, u, `{"name":"hex-remote","format":"hex","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	createRepo(t, u, `{"name":"hexes","format":"hex","kind":"virtual","virtual":{"members":["hex-local","hex-remote"],"defaultDeploy":"hex-local"}}`)
	base := u + "/hex/hexes"
	key := strings.TrimPrefix(admin["Authorization"], "Bearer ")
	mixHdr := map[string]string{"Authorization": key, "Accept": "application/vnd.hex+erlang", "Content-Type": "application/octet-stream"}
	jsonHdr := map[string]string{"Authorization": key}

	// Publish, as mix hex.publish does.
	w1 := hexTarball(t, "corp_web", "1.0.0", map[string]string{"jason": "~> 1.4"}, "one")
	w2 := hexTarball(t, "corp_web", "1.1.0", nil, "two")
	mustDo(t, 401, "POST", base+"/api/publish", string(w1), nil)
	r := mustDo(t, 201, "POST", base+"/api/publish", string(w1), mixHdr)
	if r.hdr.Get("Content-Type") != "application/vnd.hex+erlang" || !bytes.Contains(r.body, []byte("corp_web")) {
		t.Errorf("publish answer = %s %q", r.hdr.Get("Content-Type"), r.body)
	}
	mustDo(t, 200, "POST", base+"/api/publish", string(w1), mixHdr) // a retried publish
	other := hexTarball(t, "corp_web", "1.0.0", nil, "other")
	mustDo(t, 409, "POST", base+"/api/publish", string(other), mixHdr)
	mustDo(t, 409, "POST", base+"/api/publish?replace=true", string(other), mixHdr) // the repository allows no overwrites
	mustDo(t, 400, "POST", base+"/api/publish", "not a tarball", jsonHdr)
	mustDo(t, 400, "POST", base+"/api/packages/other/releases", string(w2), jsonHdr) // named for another package
	mustDo(t, 201, "POST", base+"/api/repos/acme/packages/corp_web/releases", string(w2), jsonHdr)
	mustDo(t, 405, "POST", u+"/hex/hex-remote/api/publish", string(w2), jsonHdr)

	// A virtual repository signs only what it verified: a remote member without a trusted key is refused, with a
	// message saying what to do. A package that a local member hosts needs no remote.
	if r := mustDo(t, 502, "GET", base+"/versions", "", jsonHdr); !bytes.Contains(r.body, []byte("has no trusted upstream key")) ||
		bytes.Contains(r.body, []byte("hex-remote")) {
		t.Errorf("an untrusted remote member: %s", r.body)
	}
	mustDo(t, 502, "GET", base+"/packages/jason", "", jsonHdr)
	mustDo(t, 200, "GET", base+"/packages/corp_web", "", jsonHdr)
	// The remote alone still passes the upstream's resources on, for the client to verify.
	mustDo(t, 200, "GET", u+"/hex/hex-remote/packages/jason", "", jsonHdr)
	// The fake upstream is not hex.pm, but signs as hexpm, the name its key is trusted for by default.
	mustDo(t, 204, "PUT", u+"/hex/hex-remote/public_key", string(upPEM), jsonHdr)

	// The virtual repository's resources, signed with its own key under its own name.
	vkey := mustDo(t, 200, "GET", base+"/public_key", "", jsonHdr).body
	p, err := hexfmt.DecodePackage(openHex(t, mustDo(t, 200, "GET", base+"/packages/corp_web", "", jsonHdr).body, vkey))
	if err != nil || p.Name != "corp_web" || p.Repository != "hexes" || len(p.Releases) != 2 || p.Releases[0].Version != "1.0.0" {
		t.Fatalf("package = %+v, %v", p, err)
	}
	w1Sum := sha256.Sum256(w1)
	if !bytes.Equal(p.Releases[0].OuterChecksum, w1Sum[:]) || len(p.Releases[0].InnerChecksum) != 32 ||
		len(p.Releases[0].Dependencies) != 1 || p.Releases[0].Dependencies[0].Package != "jason" ||
		p.Releases[0].Dependencies[0].Repository != "hexpm" {
		t.Errorf("release = %+v", p.Releases[0])
	}
	lkey := mustDo(t, 200, "GET", u+"/hex/hex-local/public_key", "", jsonHdr).body
	if bytes.Equal(lkey, vkey) {
		t.Error("the local and virtual repositories share a key")
	}
	lp, _ := hexfmt.DecodePackage(openHex(t, mustDo(t, 200, "GET", u+"/hex/hex-local/packages/corp_web", "", jsonHdr).body, lkey))
	if lp.Repository != "hex-local" || len(lp.Releases) != 2 {
		t.Errorf("local package = %+v", lp)
	}
	if got := mustDo(t, 200, "GET", base+"/tarballs/corp_web-1.0.0.tar", "", jsonHdr).body; !bytes.Equal(got, w1) {
		t.Error("the tarball differs")
	}
	// The upstream's corp_web is never offered through the virtual repository.
	mustDo(t, 404, "GET", base+"/tarballs/corp_web-9.9.9.tar", "", jsonHdr)
	vs, _ := hexfmt.DecodeVersions(openHex(t, mustDo(t, 200, "GET", base+"/versions", "", jsonHdr).body, vkey))
	if vs.Repository != "hexes" || len(vs.Packages) != 2 || vs.Packages[0].Name != "corp_web" ||
		!slices.Equal(vs.Packages[0].Versions, []string{"1.0.0", "1.1.0"}) || vs.Packages[1].Name != "jason" {
		t.Errorf("versions = %+v", vs)
	}
	ns, _ := hexfmt.DecodeNames(openHex(t, mustDo(t, 200, "GET", base+"/names", "", jsonHdr).body, vkey))
	if len(ns.Packages) != 2 || ns.Packages[0].Name != "corp_web" || ns.Packages[0].Updated == 0 {
		t.Errorf("names = %+v", ns)
	}

	// The remote passes the upstream's resources through unchanged, with their freshness header and key lists.
	rr := mustDo(t, 200, "GET", u+"/hex/hex-remote/packages/jason", "", jsonHdr)
	if !bytes.Equal(rr.body, jasonPkg) || rr.hdr.Get("X-Hex-Freshness") != "expires=1; key=00; sig=upstream" {
		t.Errorf("remote package = %d bytes, freshness %q", len(rr.body), rr.hdr.Get("X-Hex-Freshness"))
	}
	for p, want := range map[string]string{"/names": string(names), "/versions": string(versions), "/public_key": string(upPEM),
		"/keys/signing": "key list /keys/signing", "/keys/intermediate": "key list /keys/intermediate"} {
		if got := mustDo(t, 200, "GET", u+"/hex/hex-remote"+p, "", jsonHdr).body; string(got) != want {
			t.Errorf("remote %s = %q", p, got)
		}
	}
	// Clients fetch key lists without credentials (hex_core sends no repository key with them); the remote serves
	// them to anyone, and fetches them without its own credentials.
	for _, p := range []string{"/keys/signing", "/keys/intermediate"} {
		if got := mustDo(t, 200, "GET", u+"/hex/hex-remote"+p, "", nil).body; string(got) != "key list "+p {
			t.Errorf("remote %s without credentials = %q", p, got)
		}
	}
	mustDo(t, 401, "GET", u+"/hex/hex-remote/versions", "", nil)
	mustDo(t, 404, "GET", u+"/hex/hex-local/keys/signing", "", jsonHdr)
	mustDo(t, 401, "GET", u+"/hex/hex-local/keys/signing", "", nil) // as the format answers anonymous callers
	for range 2 {
		if got := mustDo(t, 200, "GET", base+"/tarballs/jason-1.4.0.tar", "", jsonHdr).body; !bytes.Equal(got, jason) {
			t.Error("the remote tarball differs")
		}
	}
	if hits.Load() != 1 {
		t.Errorf("the upstream tarball was fetched %d times", hits.Load())
	}
	mustDo(t, 502, "GET", u+"/hex/hex-remote/tarballs/bad-1.0.0.tar", "", jsonHdr) // the checksum differs
	vp, _ := hexfmt.DecodePackage(openHex(t, mustDo(t, 200, "GET", base+"/packages/jason", "", jsonHdr).body, vkey))
	if vp.Repository != "hexes" || len(vp.Releases) != 1 || !bytes.Equal(vp.Releases[0].OuterChecksum, jasonSum[:]) {
		t.Errorf("the virtual repository's jason = %+v", vp)
	}

	// A trusted upstream key: resources that do not verify with it are refused.
	mustDo(t, 401, "PUT", u+"/hex/hex-remote/public_key", string(upPEM), nil)
	mustDo(t, 405, "PUT", u+"/hex/hex-local/public_key", string(upPEM), jsonHdr)
	mustDo(t, 400, "PUT", u+"/hex/hex-remote/public_key", "not a key", jsonHdr)
	otherKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	otherDER, _ := x509.MarshalPKIXPublicKey(&otherKey.PublicKey)
	mustDo(t, 204, "PUT", u+"/hex/hex-remote/public_key", string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: otherDER})), jsonHdr)
	mustDo(t, 502, "GET", u+"/hex/hex-remote/packages/jason", "", jsonHdr)
	mustDo(t, 502, "GET", base+"/packages/jason", "", jsonHdr)
	mustDo(t, 204, "PUT", u+"/hex/hex-remote/public_key", string(upPEM), jsonHdr)
	mustDo(t, 200, "GET", u+"/hex/hex-remote/packages/jason", "", jsonHdr)
	// Resources verify with the key but are not the ones asked for: signed for another repository, or another package.
	mustDo(t, 502, "GET", u+"/hex/hex-remote/packages/replayed", "", jsonHdr)
	mustDo(t, 502, "GET", base+"/packages/replayed", "", jsonHdr)
	mustDo(t, 502, "GET", u+"/hex/hex-remote/packages/swapped", "", jsonHdr)
	mustDo(t, 400, "PUT", u+"/hex/hex-remote/public_key?repository=Not%20a%20name", string(upPEM), jsonHdr)
	mustDo(t, 204, "PUT", u+"/hex/hex-remote/public_key?repository=hexpm:acme", string(upPEM), jsonHdr)
	mustDo(t, 502, "GET", u+"/hex/hex-remote/packages/jason", "", jsonHdr) // signed as hexpm
	mustDo(t, 502, "GET", base+"/packages/jason", "", jsonHdr)
	mustDo(t, 204, "DELETE", u+"/hex/hex-remote/public_key", "", jsonHdr)
	mustDo(t, 502, "GET", base+"/packages/jason", "", jsonHdr)
	mustDo(t, 204, "PUT", u+"/hex/hex-remote/public_key?repository=hexpm", string(upPEM), jsonHdr)
	mustDo(t, 200, "GET", base+"/packages/jason", "", jsonHdr)

	// A path-limited reader sees only what it may read; a remote's signed listings cannot be filtered for it.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"hexdev","password":"`+userPW+`"}`, admin)
	dev := map[string]string{"Authorization": newKey(t, u, "hexdev")}
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"hex-dev","repositories":["hexes","hex-local","hex-remote"],
		"paths":["jason/**"],"grants":[{"user":"hexdev","actions":["read"]}]}`, admin)
	dvs, _ := hexfmt.DecodeVersions(openHex(t, mustDo(t, 200, "GET", base+"/versions", "", dev).body, vkey))
	if len(dvs.Packages) != 1 || dvs.Packages[0].Name != "jason" {
		t.Errorf("versions for a path-limited reader = %+v", dvs)
	}
	mustDo(t, 404, "GET", base+"/packages/corp_web", "", dev)
	mustDo(t, 403, "GET", base+"/tarballs/corp_web-1.0.0.tar", "", dev)
	mustDo(t, 200, "GET", base+"/tarballs/jason-1.4.0.tar", "", dev)
	mustDo(t, 403, "GET", u+"/hex/hex-remote/versions", "", dev)
	mustDo(t, 200, "GET", u+"/hex/hex-remote/packages/jason", "", dev)
	mustDo(t, 403, "POST", base+"/api/publish", string(hexTarball(t, "corp_web", "2.0.0", nil, "")), dev)

	// Retire (as mix sends it, in Erlang terms) and unretire: changing a published release needs delete, as Cargo's
	// yank and npm's deprecate do, not just deploy.
	mustDo(t, 201, "POST", u+"/api/v1/users", `{"username":"hexpub","password":"`+userPW+`"}`, admin)
	pub := newKey(t, u, "hexpub")
	mustDo(t, 201, "POST", u+"/api/v1/permissions", `{"name":"hex-pub","repositories":["hexes","hex-local"],
		"grants":[{"user":"hexpub","actions":["read","deploy"]}]}`, admin)
	pubRetire := map[string]string{"Authorization": pub, "Content-Type": "application/vnd.hex+erlang"}
	security := string(etfMap(map[string]string{"reason": "security", "message": "CVE"}))
	mustDo(t, 403, "POST", base+"/api/packages/corp_web/releases/1.0.0/retire", security, pubRetire)
	mustDo(t, 403, "DELETE", base+"/api/packages/corp_web/releases/1.0.0/retire", "", map[string]string{"Authorization": pub})
	retire := map[string]string{"Authorization": key, "Content-Type": "application/vnd.hex+erlang"}
	mustDo(t, 400, "POST", base+"/api/packages/corp_web/releases/1.0.0/retire", string(etfMap(map[string]string{"reason": "nope"})), retire)
	mustDo(t, 204, "POST", base+"/api/packages/corp_web/releases/1.0.0/retire",
		string(etfMap(map[string]string{"reason": "security", "message": "CVE"})), retire)
	p, _ = hexfmt.DecodePackage(openHex(t, mustDo(t, 200, "GET", base+"/packages/corp_web", "", jsonHdr).body, vkey))
	if p.Releases[0].Retired == nil || p.Releases[0].Retired.Reason != 2 || p.Releases[0].Retired.Message != "CVE" || p.Releases[1].Retired != nil {
		t.Errorf("retired releases = %+v", p.Releases)
	}
	vs, _ = hexfmt.DecodeVersions(openHex(t, mustDo(t, 200, "GET", base+"/versions", "", jsonHdr).body, vkey))
	if !slices.Equal(vs.Packages[0].Retired, []int32{0}) {
		t.Errorf("retired versions = %+v", vs.Packages[0])
	}
	var info struct {
		Latest  string         `json:"latest_version"`
		Retired map[string]any `json:"retirements"`
		Configs map[string]string
	}
	mustDo(t, 200, "GET", base+"/api/packages/corp_web", "", jsonHdr).json(t, &info)
	if info.Latest != "1.1.0" || info.Retired["1.0.0"] == nil || info.Configs["mix.exs"] != `{:corp_web, "~> 1.1", repo: "hexes"}` {
		t.Errorf("package info = %+v", info)
	}
	// A remote's package info lists its releases without downloading a tarball for the description.
	before := hits.Load()
	mustDo(t, 200, "GET", u+"/hex/hex-remote/api/packages/corp_web", "", jsonHdr).json(t, &info)
	if info.Latest != "9.9.9" || hits.Load() != before {
		t.Errorf("remote package info = %+v, after %d upstream tarball fetches", info, hits.Load()-before)
	}
	mustDo(t, 204, "DELETE", base+"/api/packages/corp_web/releases/1.0.0/retire", "", jsonHdr)
	p, _ = hexfmt.DecodePackage(openHex(t, mustDo(t, 200, "GET", base+"/packages/corp_web", "", jsonHdr).body, vkey))
	if p.Releases[0].Retired != nil {
		t.Errorf("unretired release = %+v", p.Releases[0])
	}

	// Revert.
	mustDo(t, 403, "DELETE", base+"/api/packages/corp_web/releases/1.1.0", "", dev)
	mustDo(t, 204, "DELETE", base+"/api/packages/corp_web/releases/1.1.0", "", jsonHdr)
	mustDo(t, 404, "GET", base+"/tarballs/corp_web-1.1.0.tar", "", jsonHdr)
	mustDo(t, 404, "DELETE", base+"/api/packages/corp_web/releases/1.1.0", "", jsonHdr)

	// An upstream answer that is not a registry resource.
	tampered.Store(true)
	createRepo(t, u, `{"name":"hex-remote2","format":"hex","kind":"remote","remote":{"url":"`+up.URL+`"}}`)
	mustDo(t, 204, "PUT", u+"/hex/hex-remote2/public_key", string(upPEM), jsonHdr)
	mustDo(t, 502, "GET", u+"/hex/hex-remote2/packages/jason", "", jsonHdr)
}

// TestHexKeyLists covers a remote's key lists as the current Hex client fetches them, without credentials: fetched
// from the upstream without the remote's credentials (even when it has some), once per metadata TTL, served to
// anyone; an upstream that refuses them without credentials, asked once per retry window and, for a caller that may
// read the remote, asked again with the remote's credentials, whose copy no one else gets; and the key lists of
// local and virtual repositories, which have none.
func TestHexKeyLists(t *testing.T) {
	type hit struct{ path, user, pass string }
	var (
		mu   sync.Mutex
		hits []hit
	)
	count := func(path string, creds bool) int {
		mu.Lock()
		defer mu.Unlock()
		n := 0
		for _, h := range hits {
			if h.path == path && (h.user != "" || h.pass != "") == creds {
				n++
			}
		}
		return n
	}
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		user, pass, _ := r.BasicAuth()
		if a := r.Header.Get("Authorization"); a != "" && user == "" {
			pass = a // any other credentials
		}
		mu.Lock()
		hits = append(hits, hit{r.URL.Path, user, pass})
		mu.Unlock()
		switch {
		case strings.HasPrefix(r.URL.Path, "/open/keys/"):
			_, _ = w.Write([]byte("open " + r.URL.Path))
		case strings.HasPrefix(r.URL.Path, "/locked/keys/") && user == "u" && pass == "p":
			_, _ = w.Write([]byte("locked " + r.URL.Path))
		case strings.HasPrefix(r.URL.Path, "/locked/keys/"):
			w.WriteHeader(http.StatusUnauthorized)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	u := cluster(t, 1)[0].url
	createRepo(t, u, `{"name":"kl-open","format":"hex","kind":"remote","remote":{"url":"`+up.URL+`/open","username":"u","password":"p"}}`)
	createRepo(t, u, `{"name":"kl-locked","format":"hex","kind":"remote","remote":{"url":"`+up.URL+`/locked","username":"u","password":"p"}}`)
	createRepo(t, u, `{"name":"kl-bare","format":"hex","kind":"remote","remote":{"url":"`+up.URL+`/locked"}}`)
	createRepo(t, u, `{"name":"kl-local","format":"hex","kind":"local"}`)
	createRepo(t, u, `{"name":"kl-virtual","format":"hex","kind":"virtual","virtual":{"members":["kl-local","kl-open"]}}`)

	// A cold cache, a remote with credentials: the upstream is asked without them, once for many requests.
	for _, hdr := range []map[string]string{nil, admin, nil, admin} {
		for _, name := range []string{"intermediate", "signing"} {
			if got := mustDo(t, 200, "GET", u+"/hex/kl-open/keys/"+name, "", hdr).body; string(got) != "open /open/keys/"+name {
				t.Errorf("kl-open keys/%s = %q", name, got)
			}
		}
	}
	for _, name := range []string{"intermediate", "signing"} {
		if n, c := count("/open/keys/"+name, false), count("/open/keys/"+name, true); n != 1 || c != 0 {
			t.Errorf("upstream asked for keys/%s %d times without credentials, %d times with them; want once, never", name, n, c)
		}
	}

	// An upstream that wants credentials for its key lists: anyone else gets an error, and the upstream is asked
	// once per retry window, not on every request.
	locked := u + "/hex/kl-locked/keys/signing"
	for range 3 {
		mustDo(t, 502, "GET", locked, "", nil)
	}
	if n := count("/locked/keys/signing", false); n != 1 {
		t.Errorf("a refusing upstream was asked %d times; want once", n)
	}
	// A caller that may read the remote gets it fetched with the remote's credentials, once.
	for range 2 {
		if got := mustDo(t, 200, "GET", locked, "", admin).body; string(got) != "locked /locked/keys/signing" {
			t.Errorf("kl-locked keys/signing = %q", got)
		}
	}
	if n, c := count("/locked/keys/signing", false), count("/locked/keys/signing", true); n != 1 || c != 1 {
		t.Errorf("upstream asked %d times without credentials, %d times with them; want once each", n, c)
	}
	// The copy fetched with credentials is served to no one else.
	if r := mustDo(t, 502, "GET", locked, "", nil); bytes.Contains(r.body, []byte("locked /locked")) {
		t.Errorf("an anonymous caller got the credentialed key list: %q", r.body)
	}
	// A remote without credentials has nothing to retry with.
	mustDo(t, 502, "GET", u+"/hex/kl-bare/keys/signing", "", admin)
	if c := count("/locked/keys/signing", true); c != 1 {
		t.Errorf("upstream asked with credentials %d times; want once", c)
	}

	// Local and virtual repositories have no key lists; to anonymous callers they answer as the format's other
	// resources do.
	for _, rp := range []string{"kl-local", "kl-virtual"} {
		mustDo(t, 401, "GET", u+"/hex/"+rp+"/keys/signing", "", nil)
		mustDo(t, 404, "GET", u+"/hex/"+rp+"/keys/signing", "", admin)
	}
}
