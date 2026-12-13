// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"compress/gzip"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/formats/rpm/rpmtest"
)

// distroRecord is an OSV record as Debian, Ubuntu and Alpine publish them: the affected package is the source
// package, with an ECOSYSTEM range in the release's ecosystem.
func distroRecord(id, alias, ecosystem, source, fixed string) string {
	return `{"id":"` + id + `","aliases":["` + alias + `"],"modified":"2026-11-01T00:00:00Z","summary":"Problem in ` +
		source + `","database_specific":{"severity":"HIGH"},"affected":[{"package":{"ecosystem":"` + ecosystem +
		`","name":"` + source + `"},"ranges":[{"type":"ECOSYSTEM","events":[{"introduced":"0"},{"fixed":"` + fixed + `"}]}]}]}`
}

// TestDistributionPackagesVulnerabilityGate checks that the gate applies to .deb and .apk packages: a repository's
// distribution (or, for apk, the release branch in the path) places them in an OSV ecosystem, and they match the
// advisories of their source package. Packages that cannot be placed are served, and counted.
func TestDistributionPackagesVulnerabilityGate(t *testing.T) {
	n := cluster(t, 1)[0]
	a := n.url
	// The unplaced counter is process-wide, so earlier tests (or earlier runs with -count) may have counted these
	// repository names too: the test checks what it adds.
	unplaced := func() map[string]float64 {
		text := string(mustDo(t, 200, "GET", a+"/metrics", "", admin).body)
		out := map[string]float64{}
		for _, k := range [][2]string{{"deb-nodist", "deb"}, {"apk-local", "apk"}} {
			out[k[0]], _ = metric(text, "stashyard_vuln_gate_unplaced_total", `repository="`+k[0]+`"`, `type="`+k[1]+`"`)
		}
		return out
	}
	unplacedBefore := unplaced()
	for feed, recs := range map[string][]string{
		"Debian": {distroRecord("DEBIAN-CVE-2026-0101", "CVE-2026-0101", "Debian:12", "openssl", "3.0.11-2"),
			// Debian advisories name source packages with source versions: gcc 4:12.2.0-3 is built from
			// gcc-defaults 1.203, which this one affects (the binary's version, with its epoch, never would be).
			distroRecord("DEBIAN-CVE-2026-0103", "CVE-2026-0103", "Debian:12", "gcc-defaults", "1.210")},
		"Alpine": {distroRecord("ALPINE-CVE-2026-0102", "CVE-2026-0102", "Alpine:v3.18", "openssl", "3.1.4-r1")},
		// Rocky Linux advisories name binary packages, with epochs.
		"Rocky Linux": {distroRecord("RLSA-2026:0104", "CVE-2026-0104", "Rocky Linux:9", "openssl-libs", "1:3.0.7-28.el9")},
	} {
		if r := do(t, "POST", a+"/api/v1/vulnerabilities/import?feed="+url.QueryEscape(feed), bytes.NewReader(osvZip(t, recs...)), admin); r.code != 200 {
			t.Fatalf("import %s: %d %s", feed, r.code, r.body)
		}
	}
	blocked := func(u, cve string) {
		t.Helper()
		r := mustDo(t, 403, "GET", u, "", nil)
		if !strings.Contains(string(r.body), cve) || r.hdr.Get("X-Stashyard-Blocked") != "vulnerability-policy" {
			t.Errorf("%s: blocked body = %s", u, r.body)
		}
	}

	// A remote of a Debian 12 archive: a binary package pinned by the upstream's Packages file, built from the
	// vulnerable openssl source, is refused.
	vulnDeb := makeDeb(t, "libssl3", "3.0.11-1", "amd64", "remote", "Source: openssl\n")
	var pk bytes.Buffer
	fmt.Fprintf(&pk, "Package: libssl3\nSource: openssl (3.0.11-1)\nVersion: 3.0.11-1\nArchitecture: amd64\n"+
		"Filename: pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb\nSize: %d\nSHA256: %s\n\n", len(vulnDeb), sha256Hex(vulnDeb))
	var packagesGz bytes.Buffer
	zw := gzip.NewWriter(&packagesGz)
	_, _ = zw.Write(pk.Bytes())
	_ = zw.Close()
	release := fmt.Sprintf("Origin: Upstream\nSuite: stable\nCodename: bookworm\nDate: Sat, 09 Nov 2026 10:00:00 UTC\n"+
		"Architectures: amd64\nComponents: main\nSHA256:\n %s %d main/binary-amd64/Packages.gz\n",
		sha256Hex(packagesGz.Bytes()), packagesGz.Len())
	up := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/debian/dists/bookworm/Release":
			_, _ = w.Write([]byte(release))
		case "/debian/dists/bookworm/main/binary-amd64/Packages.gz":
			_, _ = w.Write(packagesGz.Bytes())
		case "/debian/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "/debian/pool/main/o/openssl/libssl3-direct_3.0.11-1_amd64.deb":
			_, _ = w.Write(vulnDeb)
		case "/debian/pool/main/b/broken/broken_1.0_amd64.deb":
			_, _ = w.Write([]byte("not a package the server can read"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer up.Close()
	createRepo(t, a, `{"name":"deb-remote","format":"apt","kind":"remote","anonymousRead":true,
		"remote":{"url":"`+up.URL+`/debian","distribution":"debian:12"},"vulnerabilities":{"mode":"block","fixedOnly":true}}`)
	mustDo(t, 200, "GET", a+"/apt/deb-remote/dists/bookworm/Release", "", nil)
	mustDo(t, 200, "GET", a+"/apt/deb-remote/dists/bookworm/main/binary-amd64/Packages.gz", "", nil)
	blocked(a+"/apt/deb-remote/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "CVE-2026-0101")
	// A pool file no cached Packages file lists (fetched directly) is checked by its own control file.
	blocked(a+"/apt/deb-remote/pool/main/o/openssl/libssl3-direct_3.0.11-1_amd64.deb", "CVE-2026-0101")

	// One whose control file cannot be read is refused where the gate blocks, and served where it is off or only
	// reports.
	broken := "/pool/main/b/broken/broken_1.0_amd64.deb"
	if r := do(t, "GET", a+"/apt/deb-remote"+broken, nil, nil); r.code < 500 {
		t.Errorf("unreadable package in block mode = %d", r.code)
	}
	for _, mode := range []string{"off", "report-only"} {
		createRepo(t, a, `{"name":"deb-remote-`+mode+`","format":"apt","kind":"remote","anonymousRead":true,
			"remote":{"url":"`+up.URL+`/debian","distribution":"debian:12"},"vulnerabilities":{"mode":"`+mode+`"}}`)
		mustDo(t, 200, "GET", a+"/apt/deb-remote-"+mode+broken, "", nil)
	}

	// A remote that caches the package before it has a distribution checks it once it has one.
	late := `{"name":"deb-remote-late","format":"apt","kind":"remote","anonymousRead":true,
		"remote":{"url":"` + up.URL + `/debian"%s},"vulnerabilities":{"mode":"block"}}`
	createRepo(t, a, fmt.Sprintf(late, ""))
	mustDo(t, 200, "GET", a+"/apt/deb-remote-late/dists/bookworm/Release", "", nil)
	mustDo(t, 200, "GET", a+"/apt/deb-remote-late/dists/bookworm/main/binary-amd64/Packages.gz", "", nil)
	mustDo(t, 200, "GET", a+"/apt/deb-remote-late/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "", nil)
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/deb-remote-late", fmt.Sprintf(late, `,"distribution":"debian:12"`), admin)
	blocked(a+"/apt/deb-remote-late/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "CVE-2026-0101")

	// A local repository with the distribution, and a virtual repository over it with none of its own.
	createRepo(t, a, `{"name":"deb-local","format":"apt","kind":"local","anonymousRead":true,
		"local":{"distribution":"debian:12"},"vulnerabilities":{"mode":"block"}}`)
	createRepo(t, a, `{"name":"deb","format":"apt","kind":"virtual","anonymousRead":true,
		"virtual":{"members":["deb-local"]},"vulnerabilities":{"mode":"block"}}`)
	mustDo(t, 201, "PUT", a+"/apt/deb-local/upload/bookworm/main/libssl3.deb",
		string(makeDeb(t, "libssl3", "3.0.11-1", "amd64", "local", "Source: openssl (3.0.11-1)\n")), admin)
	mustDo(t, 201, "PUT", a+"/apt/deb-local/upload/bookworm/main/libssl3-fixed.deb",
		string(makeDeb(t, "libssl3", "3.0.11-2", "amd64", "fixed", "Source: openssl (3.0.11-2)\n")), admin)
	blocked(a+"/apt/deb-local/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "CVE-2026-0101")
	blocked(a+"/apt/deb/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "CVE-2026-0101")
	mustDo(t, 200, "GET", a+"/apt/deb-local/pool/main/o/openssl/libssl3_3.0.11-2_amd64.deb", "", nil)
	// Source advisories are compared with the source version.
	mustDo(t, 201, "PUT", a+"/apt/deb-local/upload/bookworm/main/gcc.deb",
		string(makeDeb(t, "gcc", "4:12.2.0-3", "amd64", "gcc", "Source: gcc-defaults (1.203)\n")), admin)
	blocked(a+"/apt/deb-local/pool/main/g/gcc-defaults/gcc_12.2.0-3_amd64.deb", "CVE-2026-0103")

	// rpm: packages fetched without a primary.xml listing them are checked with the epoch from their header, so a
	// fixed 1:3.0.7-28.el9 passes and 1:3.0.7-27.el9 is refused.
	rpmOf := func(release string) []byte {
		tags := append(rpmtest.Tags("openssl-libs", "3.0.7", release, "x86_64"), rpmtest.Tag{Tag: 1003, Val: []int32{1}})
		return rpmtest.Build(tags, []byte("payload "+release))
	}
	rpmUp := httptest.NewServer(servesBinaries(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/rocky/Packages/openssl-libs-3.0.7-28.el9.x86_64.rpm":
			_, _ = w.Write(rpmOf("28.el9"))
		case "/rocky/Packages/openssl-libs-3.0.7-27.el9.x86_64.rpm":
			_, _ = w.Write(rpmOf("27.el9"))
		default:
			http.NotFound(w, r)
		}
	})))
	defer rpmUp.Close()
	createRepo(t, a, `{"name":"rocky-remote","format":"rpm","kind":"remote","anonymousRead":true,
		"remote":{"url":"`+rpmUp.URL+`/rocky","distribution":"rocky:9"},"vulnerabilities":{"mode":"block"}}`)
	mustDo(t, 200, "GET", a+"/rpm/rocky-remote/Packages/openssl-libs-3.0.7-28.el9.x86_64.rpm", "", nil)
	blocked(a+"/rpm/rocky-remote/Packages/openssl-libs-3.0.7-27.el9.x86_64.rpm", "CVE-2026-0104")

	// apk: the release comes from the branch the package is uploaded to; edge has no advisories of its own.
	createRepo(t, a, `{"name":"apk-local","format":"apk","kind":"local","anonymousRead":true,"vulnerabilities":{"mode":"block"}}`)
	libcrypto, _ := makeAPK("libcrypto3", "3.1.4-r0", "x86_64", "", "origin = openssl\n")
	mustDo(t, 201, "PUT", a+"/apk/apk-local/v3.18/main/libcrypto3-3.1.4-r0.apk", string(libcrypto), admin)
	blocked(a+"/apk/apk-local/v3.18/main/x86_64/libcrypto3-3.1.4-r0.apk", "CVE-2026-0102")
	mustDo(t, 201, "PUT", a+"/apk/apk-local/edge/main/libcrypto3-3.1.4-r0.apk", string(libcrypto), admin)
	mustDo(t, 200, "GET", a+"/apk/apk-local/edge/main/x86_64/libcrypto3-3.1.4-r0.apk", "", nil)

	// Without a distribution the package cannot be placed: it is served, and counted.
	createRepo(t, a, `{"name":"deb-nodist","format":"apt","kind":"local","anonymousRead":true,"vulnerabilities":{"mode":"block"}}`)
	mustDo(t, 201, "PUT", a+"/apt/deb-nodist/upload/bookworm/main/libssl3.deb",
		string(makeDeb(t, "libssl3", "3.0.11-1", "amd64", "local", "Source: openssl (3.0.11-1)\n")), admin)
	mustDo(t, 200, "GET", a+"/apt/deb-nodist/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "", nil)
	for repo, v := range unplaced() {
		if d := v - unplacedBefore[repo]; d != 1 {
			t.Errorf("stashyard_vuln_gate_unplaced_total for %s rose by %v, want 1", repo, d)
		}
	}

	// Setting the distribution afterwards places packages uploaded before.
	mustDo(t, 200, "PUT", a+"/api/v1/repositories/deb-nodist", `{"name":"deb-nodist","format":"apt","kind":"local",
		"anonymousRead":true,"local":{"distribution":"debian:12"},"vulnerabilities":{"mode":"block"}}`, admin)
	blocked(a+"/apt/deb-nodist/pool/main/o/openssl/libssl3_3.0.11-1_amd64.deb", "CVE-2026-0101")

	// The distribution is validated.
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"bad-dist","format":"apt","kind":"local","local":{"distribution":"alpine:v3.18"}}`, admin)
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"bad-dist","format":"npm","kind":"local","local":{"distribution":"debian:12"}}`, admin)
}
