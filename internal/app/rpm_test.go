// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/ProtonMail/go-crypto/openpgp/armor"

	"github.com/infinitedepo/stashyard/internal/formats/rpm/rpmtest"
)

// fakeRPMRepo is an upstream RPM repository's metadata: repomd.xml, its signature, and the files it lists.
type fakeRPMRepo map[string][]byte

func gz(s string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = io.WriteString(zw, s)
	_ = zw.Close()
	return b.Bytes()
}

// upstreamPrimary is a primary.xml entry of an upstream package; a provide starting with "!" is an obsolete.
func upstreamPrimary(name, ver string, pkgid string, size int, provides ...string) string {
	var p, o strings.Builder
	for _, n := range provides {
		if n, ok := strings.CutPrefix(n, "!"); ok {
			o.WriteString(`<rpm:entry name="` + n + `"/>`)
			continue
		}
		p.WriteString(`<rpm:entry name="` + n + `"/>`)
	}
	return fmt.Sprintf(`<package type="rpm"><name>%s</name><arch>x86_64</arch><version epoch="0" ver="%s" rel="1"/>`+
		`<checksum type="sha256" pkgid="YES">%s</checksum><summary>up</summary><size package="%d" installed="1" archive="1"/>`+
		`<location href="Packages/%s-%s-1.x86_64.rpm"/><format><rpm:provides>%s</rpm:provides><rpm:obsoletes>%s</rpm:obsoletes></format></package>`,
		name, ver, pkgid, size, name, ver, p.String(), o.String())
}

// generatedDoc returns a generated metadata document (filelists, other) listed in repomd.
func generatedDoc(t *testing.T, base, repomd, typ string) string {
	t.Helper()
	h := regexp.MustCompile(`repodata/[0-9a-f]+-` + typ + `\.xml\.gz`).FindString(repomd)
	zr, err := gzip.NewReader(bytes.NewReader(mustDo(t, 200, "GET", base+"/"+h, "", admin).body))
	if err != nil {
		t.Fatal(err)
	}
	b, _ := io.ReadAll(zr)
	return string(b)
}

// buildRPMRepo writes an upstream's metadata for primary entries, signed with key.
func buildRPMRepo(t *testing.T, key *openpgp.Entity, entries ...string) fakeRPMRepo {
	t.Helper()
	files := fakeRPMRepo{}
	var data strings.Builder
	var pkgids []string
	for _, e := range entries {
		pkgids = append(pkgids, regexp.MustCompile(`pkgid="YES">([0-9a-f]+)<`).FindStringSubmatch(e)[1])
	}
	docs := map[string]string{
		"primary": `<?xml version="1.0"?><metadata xmlns="http://linux.duke.edu/metadata/common" xmlns:rpm="http://linux.duke.edu/metadata/rpm" packages="` +
			fmt.Sprint(len(entries)) + `">` + strings.Join(entries, "") + `</metadata>`,
	}
	var fl, ot strings.Builder
	for i, id := range pkgids {
		name := regexp.MustCompile(`<name>([^<]+)<`).FindStringSubmatch(entries[i])[1]
		fl.WriteString(`<package pkgid="` + id + `" name="` + name + `" arch="x86_64"><version epoch="0" ver="1" rel="1"/><file>/usr/bin/` + name + `</file></package>`)
		ot.WriteString(`<package pkgid="` + id + `" name="` + name + `" arch="x86_64"><version epoch="0" ver="1" rel="1"/></package>`)
	}
	docs["filelists"] = `<filelists xmlns="http://linux.duke.edu/metadata/filelists" packages="1">` + fl.String() + `</filelists>`
	docs["other"] = `<otherdata xmlns="http://linux.duke.edu/metadata/other" packages="1">` + ot.String() + `</otherdata>`
	for _, typ := range []string{"primary", "filelists", "other"} {
		b := gz(docs[typ])
		name := sha256hex(b) + "-" + typ + ".xml.gz"
		files[name] = b
		fmt.Fprintf(&data, `<data type="%s"><checksum type="sha256">%s</checksum><location href="repodata/%s"/><timestamp>1700000000</timestamp><size>%d</size></data>`,
			typ, sha256hex(b), name, len(b))
	}
	repomd := `<?xml version="1.0"?><repomd xmlns="http://linux.duke.edu/metadata/repo"><revision>1</revision>` + data.String() + `</repomd>`
	files["repomd.xml"] = []byte(repomd)
	var sig bytes.Buffer
	if err := openpgp.ArmoredDetachSign(&sig, key, strings.NewReader(repomd), nil); err != nil {
		t.Fatal(err)
	}
	files["repomd.xml.asc"] = sig.Bytes()
	return files
}

func armoredPublic(t *testing.T, e *openpgp.Entity) string {
	t.Helper()
	var b bytes.Buffer
	aw, _ := armor.Encode(&b, openpgp.PublicKeyType, nil)
	if err := e.Serialize(aw); err != nil {
		t.Fatal(err)
	}
	_ = aw.Close()
	return b.String()
}

// generated reads a generated repository's metadata through a node: repomd.xml (checked against the
// repository's key) and the unpacked primary.xml.
func generated(t *testing.T, base string) (repomd, primary string) {
	t.Helper()
	key := mustDo(t, 200, "GET", base+"/repodata/repomd.xml.key", "", admin).body
	keys, err := openpgp.ReadArmoredKeyRing(bytes.NewReader(key))
	if err != nil {
		t.Fatal(err)
	}
	md := mustDo(t, 200, "GET", base+"/repodata/repomd.xml", "", admin).body
	sig := mustDo(t, 200, "GET", base+"/repodata/repomd.xml.asc", "", admin).body
	if _, err := openpgp.CheckArmoredDetachedSignature(keys, bytes.NewReader(md), bytes.NewReader(sig), nil); err != nil {
		t.Fatalf("repomd.xml signature: %v", err)
	}
	href := regexp.MustCompile(`repodata/[0-9a-f]+-primary\.xml\.gz`).FindString(string(md))
	b := mustDo(t, 200, "GET", base+"/"+href, "", admin).body
	if sha256hex(b) != regexp.MustCompile(`([0-9a-f]{64})-primary`).FindStringSubmatch(href)[1] {
		t.Error("primary.xml.gz does not match its name")
	}
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	p, _ := io.ReadAll(zr)
	for _, typ := range []string{"filelists", "other"} {
		h := regexp.MustCompile(`repodata/[0-9a-f]+-` + typ + `\.xml\.gz`).FindString(string(md))
		mustDo(t, 200, "GET", base+"/"+h, "", admin)
	}
	return string(md), string(p)
}

// TestRpmRepository covers RPM repositories on two nodes: uploads into directories, generated and signed
// metadata (one key on both nodes) for any directory, downloads, a pass-through remote of a fake signed upstream
// (packages checked against its primary.xml), its trusted keyring, a virtual repository that merges and re-signs
// the metadata without remote packages named or providing a locally hosted name, and deletes.
func TestRpmRepository(t *testing.T) {
	upKey, err := openpgp.NewEntity("upstream", "", "owner@example.com", nil)
	if err != nil {
		t.Fatal(err)
	}
	upPkg := rpmtest.Package("uppkg", "1.0", "1", "x86_64", "up")
	upHello := rpmtest.Package("hello", "9.0", "1", "x86_64", "upstream hello")
	badPkg := rpmtest.Package("bad", "1.0", "1", "x86_64", "bad")
	upstream := buildRPMRepo(t, upKey,
		upstreamPrimary("uppkg", "1.0", sha256hex(upPkg), len(upPkg)),
		upstreamPrimary("hello", "9.0", sha256hex(upHello), len(upHello)),
		upstreamPrimary("bad", "1.0", sha256hex(upPkg), len(badPkg)), // the wrong checksum
		upstreamPrimary("evil", "1.0", strings.Repeat("a", 64), 1, "hello"),
		upstreamPrimary("dup", "1.0", sha256hex(upPkg), len(upPkg), "hello"), // hidden, with a kept package's id
		upstreamPrimary("libfake", "1.0", strings.Repeat("b", 64), 1, "faketool"),
		upstreamPrimary("oldie", "1.0", strings.Repeat("c", 64), 1, "!hello"),
		upstreamPrimary("libother", "1.0", strings.Repeat("d", 64), 1, "libtool.so.1()(64bit)"))
	var pkgHits atomic.Int32
	up := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if name, ok := strings.CutPrefix(r.URL.Path, "/os/repodata/"); ok && upstream[name] != nil {
			_, _ = w.Write(upstream[name])
			return
		}
		switch r.URL.Path {
		case "/os/Packages/uppkg-1.0-1.x86_64.rpm":
			pkgHits.Add(1)
			_, _ = w.Write(upPkg)
		case "/os/Packages/hello-9.0-1.x86_64.rpm":
			_, _ = w.Write(upHello)
		case "/os/Packages/bad-1.0-1.x86_64.rpm":
			_, _ = w.Write(badPkg)
		default:
			http.NotFound(w, r)
		}
	}))
	defer up.Close()

	nodes := cluster(t, 2)
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"rpm-local","format":"rpm","kind":"local"}`)
	createRepo(t, a, `{"name":"rpm-remote","format":"rpm","kind":"remote","remote":{"url":"`+up.URL+`/os"}}`)
	createRepo(t, a, `{"name":"rpms","format":"rpm","kind":"virtual","virtual":{"members":["rpm-local","rpm-remote"],"defaultDeploy":"rpm-local"}}`)

	// Uploads through the virtual repository to its deploy target, into directories.
	hello := rpmtest.Package("hello", "1.0", "1", "x86_64", "local")
	upload := a + "/rpm/rpms/el9/hello.rpm"
	mustDo(t, 401, "PUT", upload, string(hello), nil)
	if r := mustDo(t, 201, "PUT", upload, string(hello), admin); !strings.Contains(string(r.body), `"el9/hello-1.0-1.x86_64.rpm"`) {
		t.Errorf("upload response %s", r.body)
	}
	mustDo(t, 201, "PUT", upload, string(hello), admin) // the same package again
	mustDo(t, 409, "PUT", upload, string(rpmtest.Package("hello", "1.0", "1", "x86_64", "changed")), admin)
	mustDo(t, 400, "PUT", upload, "not a package", admin)
	mustDo(t, 404, "PUT", a+"/rpm/rpms/repodata/x.rpm", string(hello), admin)
	tool := rpmtest.Package("tool", "2.0", "1", "noarch", "tool", "faketool", "libtool.so.1()(64bit)")
	mustDo(t, 201, "PUT", a+"/rpm/rpm-local/el8/tool.rpm", string(tool), admin)
	mustDo(t, 405, "PUT", a+"/rpm/rpm-remote/x.rpm", string(hello), admin)

	// One key on both nodes; the metadata verifies with it, for the root (everything) and for a directory.
	if !bytes.Equal(mustDo(t, 200, "GET", a+"/rpm/rpm-local/repodata/repomd.xml.key", "", admin).body,
		mustDo(t, 200, "GET", b+"/rpm/rpm-local/repodata/repomd.xml.key", "", admin).body) {
		t.Fatal("the signing key differs between nodes")
	}
	md, primary := generated(t, b+"/rpm/rpm-local")
	if !strings.Contains(primary, `<location href="el9/hello-1.0-1.x86_64.rpm"/>`) || !strings.Contains(primary, `<location href="el8/tool-2.0-1.noarch.rpm"/>`) ||
		!strings.Contains(primary, "<checksum type=\"sha256\" pkgid=\"YES\">"+sha256hex(hello)+"</checksum>") || !strings.Contains(primary, `packages="2"`) {
		t.Errorf("root primary = %s", primary)
	}
	if mdA := mustDo(t, 200, "GET", a+"/rpm/rpm-local/repodata/repomd.xml", "", admin).body; string(mdA) != md {
		t.Error("repomd.xml differs between nodes")
	}
	_, el9 := generated(t, a+"/rpm/rpm-local/el9")
	if !strings.Contains(el9, `<location href="hello-1.0-1.x86_64.rpm"/>`) || strings.Contains(el9, "tool") {
		t.Errorf("el9 primary = %s", el9)
	}
	mustDo(t, 404, "GET", a+"/rpm/rpm-local/repodata/"+strings.Repeat("0", 64)+"-primary.xml.gz", "", admin)
	mustDo(t, 401, "GET", a+"/rpm/rpm-local/repodata/repomd.xml", "", nil)

	// Downloads.
	if r := mustDo(t, 200, "GET", b+"/rpm/rpms/el9/hello-1.0-1.x86_64.rpm", "", admin); !bytes.Equal(r.body, hello) {
		t.Error("package differs")
	}

	// The remote passes the upstream's metadata through and checks packages against primary.xml.
	if r := mustDo(t, 200, "GET", b+"/rpm/rpm-remote/repodata/repomd.xml", "", admin); !bytes.Equal(r.body, upstream["repomd.xml"]) {
		t.Error("remote repomd.xml differs from the upstream's")
	}
	mustDo(t, 200, "GET", b+"/rpm/rpm-remote/repodata/repomd.xml.asc", "", admin)
	mustDo(t, 404, "GET", b+"/rpm/rpm-remote/repodata/unlisted.xml.gz", "", admin)
	for _, n := range []string{a, b} {
		if r := mustDo(t, 200, "GET", n+"/rpm/rpm-remote/Packages/uppkg-1.0-1.x86_64.rpm", "", admin); !bytes.Equal(r.body, upPkg) {
			t.Error("remote package differs")
		}
	}
	if pkgHits.Load() != 1 {
		t.Errorf("upstream package fetched %d times", pkgHits.Load())
	}
	mustDo(t, 502, "GET", a+"/rpm/rpm-remote/Packages/bad-1.0-1.x86_64.rpm", "", admin) // not what primary.xml says
	mustDo(t, 404, "GET", a+"/rpm/rpm-remote/repodata/repomd.xml.key", "", admin)

	// A virtual repository re-signs a plain-http upstream's metadata only with a trusted keyring to check it.
	mustDo(t, 400, "GET", a+"/rpm/rpms/repodata/repomd.xml", "", admin)
	mustDo(t, 401, "PUT", a+"/rpm/rpm-remote/trusted.gpg", armoredPublic(t, upKey), nil)
	mustDo(t, 400, "PUT", a+"/rpm/rpm-remote/trusted.gpg", "not a keyring", admin)
	mustDo(t, 405, "PUT", a+"/rpm/rpm-local/trusted.gpg", armoredPublic(t, upKey), admin)
	other, _ := openpgp.NewEntity("other", "", "owner@example.com", nil)
	mustDo(t, 204, "PUT", a+"/rpm/rpm-remote/trusted.gpg", armoredPublic(t, other), admin)
	mustDo(t, 502, "GET", b+"/rpm/rpm-remote/repodata/repomd.xml", "", admin) // signed by another key
	mustDo(t, 204, "PUT", a+"/rpm/rpm-remote/trusted.gpg", armoredPublic(t, upKey), admin)

	vmd, vprimary := generated(t, b+"/rpm/rpms")
	if !strings.Contains(vprimary, "<name>hello</name>") || !strings.Contains(vprimary, "<name>uppkg</name>") ||
		strings.Contains(vprimary, `ver="9.0"`) || strings.Contains(vprimary, "<name>evil</name>") || strings.Contains(vprimary, "<name>libfake</name>") ||
		strings.Contains(vprimary, "<name>dup</name>") || strings.Contains(vprimary, "<name>oldie</name>") ||
		!strings.Contains(vprimary, "<name>libother</name>") || !strings.Contains(vprimary, `packages="5"`) {
		t.Errorf("virtual primary (the upstream's hello, and what provides or obsoletes hello or faketool, must not appear; "+
			"a generated provide hides nothing) = %s", vprimary)
	}
	if fl := generatedDoc(t, b+"/rpm/rpms", vmd, "filelists"); strings.Count(fl, sha256hex(upPkg)) != 1 || strings.Contains(fl, `name="dup"`) {
		t.Errorf("virtual filelists (one entry per kept package id) = %s", fl)
	}
	if string(mustDo(t, 200, "GET", a+"/rpm/rpms/repodata/repomd.xml", "", admin).body) != vmd {
		t.Error("virtual repomd.xml differs between nodes")
	}
	if r := mustDo(t, 200, "GET", a+"/rpm/rpms/Packages/uppkg-1.0-1.x86_64.rpm", "", admin); !bytes.Equal(r.body, upPkg) {
		t.Error("virtual package from the remote differs")
	}
	mustDo(t, 404, "GET", a+"/rpm/rpms/Packages/hello-9.0-1.x86_64.rpm", "", admin) // hosted locally
	mustDo(t, 200, "GET", a+"/rpm/rpm-remote/Packages/hello-9.0-1.x86_64.rpm", "", admin)

	// Delete; the revision never goes back.
	revision := func(md string) int64 {
		n, _ := strconv.ParseInt(regexp.MustCompile(`<revision>(\d+)</revision>`).FindStringSubmatch(md)[1], 10, 64)
		return n
	}
	before := revision(md)
	mustDo(t, 401, "DELETE", a+"/rpm/rpms/el9/hello-1.0-1.x86_64.rpm", "", nil)
	mustDo(t, 204, "DELETE", a+"/rpm/rpms/el9/hello-1.0-1.x86_64.rpm", "", admin)
	mustDo(t, 404, "GET", b+"/rpm/rpm-local/el9/hello-1.0-1.x86_64.rpm", "", admin)
	md2, p := generated(t, b+"/rpm/rpm-local")
	if strings.Contains(p, "<name>hello</name>") {
		t.Errorf("primary after delete = %s", p)
	}
	if revision(md2) < before {
		t.Errorf("revision went back from %d to %d", before, revision(md2))
	}
}
