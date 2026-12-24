// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"archive/tar"
	"bytes"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"fmt"
	"math"
	"os"
	"reflect"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// buildTarball makes a package tarball as mix hex.build does: VERSION, CHECKSUM, metadata.config and
// contents.tar.gz, with the inner checksum in CHECKSUM.
func buildTarball(t testing.TB, metadata, contents string, order ...string) []byte {
	t.Helper()
	sum := sha256.Sum256([]byte("3" + metadata + contents))
	files := map[string]string{"VERSION": "3", "CHECKSUM": strings.ToUpper(hex.EncodeToString(sum[:])),
		"metadata.config": metadata, "contents.tar.gz": contents}
	if order == nil {
		order = []string{"VERSION", "CHECKSUM", "metadata.config", "contents.tar.gz"}
	}
	var b bytes.Buffer
	tw := tar.NewWriter(&b)
	for _, n := range order {
		if err := tw.WriteHeader(&tar.Header{Name: n, Mode: 0o644, Size: int64(len(files[n])), Typeflag: tar.TypeReg}); err != nil {
			t.Fatal(err)
		}
		_, _ = tw.Write([]byte(files[n]))
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.Bytes()
}

func TestReadMixTarball(t *testing.T) {
	b, err := os.ReadFile("testdata/greeter-0.3.0.tar")
	if err != nil {
		t.Fatal(err)
	}
	info, err := readTarball(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	want := []Dependency{{Package: "jason", Requirement: "~> 1.4", Repository: "hexpm"}}
	if info.Name != "greeter" || info.Version != "0.3.0" || !reflect.DeepEqual(info.Deps, want) ||
		info.Description != "A test package" || !reflect.DeepEqual(info.Licenses, []string{"Apache-2.0"}) {
		t.Errorf("info = %+v", info)
	}
	// The inner checksum is the one mix wrote in CHECKSUM.
	tr := tar.NewReader(bytes.NewReader(b))
	for {
		hdr, err := tr.Next()
		if err != nil {
			t.Fatal("no CHECKSUM")
		}
		if hdr.Name == "CHECKSUM" {
			var sum bytes.Buffer
			_, _ = sum.ReadFrom(tr)
			if got := strings.ToUpper(hex.EncodeToString(info.Inner)); got != sum.String() {
				t.Errorf("inner = %s, CHECKSUM %s", got, sum.String())
			}
			break
		}
	}
}

func TestRequirementForms(t *testing.T) {
	forms := map[string]string{
		"legacy": `[[{<<"name">>,<<"plug">>},{<<"app">>,<<"plug">>},{<<"optional">>,true},{<<"requirement">>,<<"~> 1.0">>}]]`,
		"pairs":  `[{<<"plug">>,[{<<"app">>,<<"plug">>},{<<"optional">>,true},{<<"requirement">>,<<"~> 1.0">>}]}]`,
		"map":    `#{<<"plug">> => #{<<"app">> => <<"plug">>, <<"optional">> => true, <<"requirement">> => <<"~> 1.0">>}}`,
	}
	for name, req := range forms {
		info, err := parseMetadata(`{<<"name">>,<<"web">>}.` + "\n" + `{<<"version">>,<<"1.0.0">>}.` + "\n% a comment\n" +
			`{<<"requirements">>,` + req + `}.`)
		if err != nil {
			t.Errorf("%s: %v", name, err)
			continue
		}
		if want := []Dependency{{Package: "plug", Requirement: "~> 1.0", Optional: true}}; !reflect.DeepEqual(info.Deps, want) {
			t.Errorf("%s: deps = %+v", name, info.Deps)
		}
	}
	for _, bad := range []string{
		`{<<"name">>,<<"Web">>}.{<<"version">>,<<"1.0.0">>}.`,
		`{<<"name">>,<<"web">>}.{<<"version">>,<<"1.0">>}.`,
		`{<<"name">>,<<"web">>}.{<<"version">>,<<"1.0.0">>}.{<<"requirements">>,[[{<<"app">>,<<"x">>}]]}.`,
		`{<<"name">>,<<"web">>}.{<<"version">>,<<"1.0.0">>}.{<<"requirements">>,#{<<"x">> => #{}}}.`,
		`{<<"name">>,<<"web">>} {<<"version">>,<<"1.0.0">>}.`,
		`{<<"name">>,<<"web">>}.` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + ".",
		`{<<"name">>,os:cmd("x")}.`,
	} {
		if _, err := parseMetadata(bad); err == nil {
			t.Errorf("parseMetadata(%q) accepted", bad)
		}
	}
}

func TestTerms(t *testing.T) {
	ts, err := readTerms(`{<<"a">>,<<"caf\303\251"/utf8>>}. {<<"b">>,"x\ny"}. {<<"c">>,<<104,105>>}. {<<"d">>,'q a'}. {<<"e">>,-12}. {<<"f">>,<<"\xe9">>}.`)
	if err != nil {
		t.Fatal(err)
	}
	got := []term{}
	for _, x := range ts {
		got = append(got, x.(tuple)[1])
	}
	want := []term{"caf\u00c3\u00a9", "x\ny", "hi", atom("q a"), int64(-12), "\xe9"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("terms = %#v", got)
	}
	if s, _ := readTerms(`{<<"a">>,<<"caf"/utf8>>}.`); s[0].(tuple)[1] != "caf" {
		t.Errorf("utf8 binary = %#v", s)
	}
}

func TestReadTarballRefuses(t *testing.T) {
	m := `{<<"name">>,<<"web">>}.{<<"version">>,<<"1.0.0">>}.`
	good := buildTarball(t, m, "contents")
	if info, err := readTarball(bytes.NewReader(good)); err != nil || info.Name != "web" {
		t.Fatalf("readTarball = %+v, %v", info, err)
	}
	cases := map[string][]byte{
		"contents first": buildTarball(t, m, "contents", "contents.tar.gz", "VERSION", "CHECKSUM", "metadata.config"),
		"no checksum":    buildTarball(t, m, "contents", "VERSION", "metadata.config", "contents.tar.gz"),
		"twice":          buildTarball(t, m, "contents", "VERSION", "CHECKSUM", "metadata.config", "metadata.config", "contents.tar.gz"),
		"not a tar":      []byte("not a tar"),
	}
	bad := bytes.Replace(good, []byte("contents"), []byte("Contents"), 1) // CHECKSUM no longer matches
	cases["checksum"] = bad
	for name, b := range cases {
		if _, err := readTarball(bytes.NewReader(b)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestProtoRoundTrip(t *testing.T) {
	p := &Package{Name: "web", Repository: "corp", Releases: []Release{
		{Version: "1.0.0", InnerChecksum: bytes.Repeat([]byte{1}, 32), OuterChecksum: bytes.Repeat([]byte{2}, 32), Published: 1700000000,
			Dependencies: []Dependency{{Package: "plug", Requirement: "~> 1.0", Optional: true, App: "plug_app", Repository: "hexpm"}},
			Retired:      &Retirement{Reason: 2, Message: "CVE"}},
		{Version: "1.1.0", InnerChecksum: bytes.Repeat([]byte{3}, 32)},
	}}
	got, err := DecodePackage(p.Encode())
	if err != nil || !reflect.DeepEqual(got, p) {
		t.Errorf("package = %+v, %v", got, err)
	}
	v := &Versions{Repository: "corp", Packages: []VersionedPackage{{Name: "web", Versions: []string{"1.0.0", "1.1.0"}, Retired: []int32{0}}}}
	if got, err := DecodeVersions(v.Encode()); err != nil || !reflect.DeepEqual(got, v) {
		t.Errorf("versions = %+v, %v", got, err)
	}
	n := &Names{Repository: "corp", Packages: []NamedPackage{{Name: "web", Updated: 1700000000}, {Name: "plug"}}}
	if got, err := DecodeNames(n.Encode()); err != nil || !reflect.DeepEqual(got, n) {
		t.Errorf("names = %+v, %v", got, err)
	}
	for _, b := range [][]byte{{0xff}, {0x0a, 0x05, 1}, {0x08}, {0x0b}} {
		if _, err := DecodePackage(b); err == nil {
			t.Errorf("DecodePackage(%x) accepted", b)
		}
	}
}

func TestSignedResource(t *testing.T) {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	h := &handler{sigs: map[[32]byte][]byte{}}
	payload := (&Names{Repository: "corp"}).Encode()
	b, err := h.sign(k, payload)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := openResource(b, &k.PublicKey); err != nil || !bytes.Equal(got, payload) {
		t.Errorf("openResource = %x, %v", got, err)
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := openResource(b, &other.PublicKey); err == nil {
		t.Error("a resource verified with another key")
	}
	if _, err := openResource([]byte("not gzip"), nil); err == nil {
		t.Error("not gzip was accepted")
	}
}

func TestETF(t *testing.T) {
	b, err := encodeETF(map[string]any{"version": "1.0.0", "n": 300, "big": int64(1) << 40, "neg": -5, "ok": true, "none": nil,
		"list": []any{"a", 1}, "empty": []any{}, "nested": map[string]any{"x": "y"}})
	if err != nil {
		t.Fatal(err)
	}
	v, err := decodeETF(b)
	if err != nil {
		t.Fatal(err)
	}
	want := map[string]any{"version": "1.0.0", "n": int64(300), "big": int64(1) << 40, "neg": int64(-5), "ok": true, "none": nil,
		"list": []any{"a", int64(1)}, "empty": []any{}, "nested": map[string]any{"x": "y"}}
	if !reflect.DeepEqual(v, want) {
		t.Errorf("decodeETF = %#v", v)
	}
	for _, bad := range [][]byte{nil, {131}, {131, 109, 0, 0, 0, 9, 'x'}, {131, 108, 0xff, 0xff, 0xff, 0xff}, {131, 97, 1, 2},
		append([]byte{131}, bytes.Repeat([]byte{108, 0, 0, 0, 1}, 40)...)} {
		if _, err := decodeETF(bad); err == nil {
			t.Errorf("decodeETF(%x) accepted", bad)
		}
	}
}

// TestETFIntegerRanges round-trips integers at the edges of each encoding: a small integer (one byte), a 32-bit
// integer and a small big, and refuses integers a term or a body cannot hold.
func TestETFIntegerRanges(t *testing.T) {
	for _, c := range []struct {
		n   int64
		tag byte
	}{
		{0, etfSmallInt}, {255, etfSmallInt}, {256, etfInt}, {-1, etfInt}, {math.MaxInt32, etfInt},
		{math.MinInt32, etfInt}, {math.MaxInt32 + 1, etfSmallBig}, {math.MinInt32 - 1, etfSmallBig},
		{math.MaxInt64, etfSmallBig}, {math.MinInt64, etfSmallBig},
	} {
		b, err := encodeETF(c.n)
		if err != nil {
			t.Fatal(err)
		}
		if b[1] != c.tag {
			t.Errorf("encodeETF(%d) has tag %d, want %d", c.n, b[1], c.tag)
		}
		if v, err := decodeETF(b); err != nil || v != c.n {
			t.Errorf("decodeETF(encodeETF(%d)) = %v, %v", c.n, v, err)
		}
	}
	// A small big beyond 64 bits.
	if v, err := decodeETF([]byte{131, etfSmallBig, 9, 0, 1, 1, 1, 1, 1, 1, 1, 1, 1}); err == nil {
		t.Errorf("decodeETF of a 72-bit integer = %v", v)
	}
	// An integer term beyond 64 bits, either way.
	for _, s := range []string{"{n, 9223372036854775808}.", "{n, -9223372036854775809}.", "{n, 99999999999999999999999}."} {
		if _, err := readTerms(s); err == nil {
			t.Errorf("readTerms(%q) accepted", s)
		}
	}
	if terms, err := readTerms("{n, 9223372036854775807}. {m, -9223372036854775808}."); err != nil || len(terms) != 2 {
		t.Errorf("readTerms of the int64 limits = %v, %v", terms, err)
	}
}

// TestETFCounts refuses lists, tuples and maps whose element count the body cannot hold, before allocating for them.
func TestETFCounts(t *testing.T) {
	for _, b := range [][]byte{
		{131, etfList, 0xff, 0xff, 0xff, 0xff, etfNil},
		{131, etfMap, 0xff, 0xff, 0xff, 0xff},
		{131, etfMap, 0, 0, 0, 2, etfNil, etfNil},
		{131, etfLargeTup, 0x7f, 0xff, 0xff, 0xff},
		{131, etfSmallTup, 255, etfNil},
	} {
		if allocs := testing.AllocsPerRun(10, func() { _, _ = decodeETF(b) }); allocs > 10 {
			t.Errorf("decodeETF(%x) allocates %v times", b, allocs)
		}
		if v, err := decodeETF(b); err == nil {
			t.Errorf("decodeETF(%x) = %v", b, v)
		}
	}
}

func TestParseTarballName(t *testing.T) {
	if n, v, ok := parseTarball("plug_crypto-2.2.1-rc.1.tar"); !ok || n != "plug_crypto" || v != "2.2.1-rc.1" {
		t.Errorf("parseTarball = %q %q %v", n, v, ok)
	}
	for _, f := range []string{"plug.tar", "Plug-1.0.0.tar", "plug-1.0.tar", "plug-1.0.0.tgz", "_x-1.0.0.tar", ""} {
		if _, _, ok := parseTarball(f); ok {
			t.Errorf("parseTarball(%q) accepted", f)
		}
	}
}

// TestHexpmPublicKey checks the built-in key of repo.hex.pm: the one hex.pm publishes at /public_key and Hex clients
// had built in (SHA-256 of its DER below), and that it verifies a resource repo.hex.pm served
// (testdata/hexpm-packages-jason, /packages/jason as recorded), whose origin is hexpm.
func TestHexpmPublicKey(t *testing.T) {
	k, err := parsePublicKey([]byte(hexpmPublicKey))
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(k)
	if got := fmt.Sprintf("%x", sha256.Sum256(der)); got != "f137a9cdf0665cc355cfe330013760e55fbe0544072b6d4ef29169fd4141da73" {
		t.Errorf("the built-in hex.pm key has fingerprint %s", got)
	}
	b, err := os.ReadFile("testdata/hexpm-packages-jason")
	if err != nil {
		t.Fatal(err)
	}
	payload, err := openResource(b, k)
	if err != nil {
		t.Fatalf("hex.pm's resource does not verify with the built-in key: %v", err)
	}
	if err := checkOrigin("packages/jason", payload, "hexpm"); err != nil {
		t.Error(err)
	}
	for which, repository := range map[string]string{"packages/jason": "hexpm:acme", "packages/plug": "hexpm"} {
		if checkOrigin(which, payload, repository) == nil {
			t.Errorf("checkOrigin(%s, %s) accepted hex.pm's jason", which, repository)
		}
	}
	other, _ := rsa.GenerateKey(rand.Reader, 2048)
	if _, err := openResource(b, &other.PublicKey); err == nil {
		t.Error("hex.pm's resource verifies with another key")
	}
}

func TestTrustDefaults(t *testing.T) {
	for u, want := range map[string]bool{
		"https://repo.hex.pm": true, "https://repo.hex.pm/": true, "https://REPO.hex.pm": true,
		"http://repo.hex.pm": false, "https://repo.hex.pm:8443": false, "https://repo.hex.pm/repos/acme": false,
		"https://repo.hex.pm.example.org": false, "https://registry.example.org/hex/hexpm": false,
	} {
		rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: u}}
		if isHexpm(rp) != want {
			t.Errorf("isHexpm(%s) = %v", u, !want)
		}
	}
	for u, want := range map[string]string{
		"https://repo.hex.pm": "hexpm", "https://registry.example.org/hex/corp": "corp",
		"https://registry.example.org/hex/corp/": "corp", "https://mirror.example.org/hexpm": "hexpm",
	} {
		if got := defaultRepository(&repo.Repository{Remote: &repo.RemoteConfig{URL: u}}); got != want {
			t.Errorf("defaultRepository(%s) = %q, want %q", u, got, want)
		}
	}
	names := (&Names{Repository: "hexpm"}).Encode()
	if checkOrigin("names", names, "hexpm") != nil || checkOrigin("names", names, "corp") == nil {
		t.Error("checkOrigin does not check the names' repository")
	}
	versions := (&Versions{Repository: "corp"}).Encode()
	if checkOrigin("versions", versions, "corp") != nil || checkOrigin("versions", versions, "hexpm") == nil {
		t.Error("checkOrigin does not check the versions' repository")
	}
}
