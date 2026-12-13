// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"archive/zip"
	"bytes"
	"crypto/rand"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
)

// fakeTrivyRootfs writes a stand-in for the trivy command that checks it was asked to scan a directory as a root
// filesystem, counts its runs in count, and reports one high vulnerability when a file under it contains
// VULNERABLE.
func fakeTrivyRootfs(t *testing.T) (path, count string) {
	t.Helper()
	dir := t.TempDir()
	path, count = filepath.Join(dir, "trivy"), filepath.Join(dir, "count")
	script := `#!/bin/sh
for a in "$@"; do case "$a" in --download-db-only|--download-java-db-only) exit 0 ;; esac; done
[ "$1" = "rootfs" ] || { echo "not a rootfs scan: $*" >&2; exit 2; }
for a in "$@"; do target="$a"; done
[ -d "$target" ] || { echo "no directory at $target" >&2; exit 2; }
echo run >> ` + count + `
if grep -rq VULNERABLE "$target"; then
  printf '{"Results":[{"Target":"jar","Vulnerabilities":[{"VulnerabilityID":"CVE-2026-0042","PkgName":"org.example:bundled","InstalledVersion":"1.0","FixedVersion":"1.1","Severity":"HIGH","Title":"vendored flaw"}]}]}'
else
  printf '{"Results":[]}'
fi
`
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	return path, count
}

func jar(t *testing.T, files map[string][]byte) string {
	t.Helper()
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for name, body := range files {
		w, err := zw.CreateHeader(&zip.FileHeader{Name: name, Method: zip.Store})
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write(body); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	return b.String()
}

// TestArchiveContentScan covers the optional content scan of package archives (requirements §6): one scan per
// archive across nodes, vendored vulnerabilities blocked, the size cap and unsafe archives failing closed in block
// mode, report-only mode, exceptions, and a failing scanner.
func TestArchiveContentScan(t *testing.T) {
	trivy, count := fakeTrivyRootfs(t)
	nodes := clusterWith(t, 2, func(c *config.Config) {
		c.Vulnerabilities.Trivy.Path = trivy
		c.Vulnerabilities.Trivy.Archives.Enabled = true
		c.Vulnerabilities.Trivy.Archives.MaxSize = 32 << 10
	})
	a, b := nodes[0].url, nodes[1].url
	createRepo(t, a, `{"name":"jars","format":"maven","kind":"local","anonymousRead":true}`)
	createRepo(t, a, `{"name":"jars-report","format":"maven","kind":"local","anonymousRead":true,
		"vulnerabilities":{"mode":"report-only"}}`)
	put := func(repo, name, body string) string {
		p := "/maven/" + repo + "/org/example/" + name + "/1.0/" + name + "-1.0.jar"
		mustDo(t, 201, "PUT", a+p, body, admin)
		return p
	}

	clean := put("jars", "clean", jar(t, map[string][]byte{"META-INF/MANIFEST.MF": []byte("Manifest-Version: 1.0")}))
	vulnerable := put("jars", "fat", jar(t, map[string][]byte{"BOOT-INF/lib/bundled.txt": []byte("VULNERABLE")}))
	pom := "/maven/jars/org/example/clean/1.0/clean-1.0.pom"
	mustDo(t, 201, "PUT", a+pom, "<project/>", admin)
	if n := runs(t, count); n != 0 {
		t.Fatalf("scanned %d times on upload; scans happen on first download", n)
	}

	mustDo(t, 200, "GET", b+clean, "", nil)
	mustDo(t, 200, "GET", a+clean, "", nil)
	mustDo(t, 200, "GET", a+pom, "", nil) // not an archive
	if n := runs(t, count); n != 1 {
		t.Errorf("clean jar scanned %d times, want once across nodes", n)
	}
	r := do(t, "GET", b+vulnerable, nil, nil)
	if r.code != 403 || !strings.Contains(string(r.body), "CVE-2026-0042 (high, fixed in org.example:bundled 1.1)") {
		t.Fatalf("vulnerable jar = %d %s", r.code, r.body)
	}
	if n := runs(t, count); n != 2 {
		t.Errorf("scanned %d times", n)
	}

	// Over the size cap, or unsafe to extract: not scanned, and refused in block mode with the reason.
	big := make([]byte, 40<<10)
	_, _ = rand.Read(big)
	bigJar := jar(t, map[string][]byte{"blob.bin": big})
	tooBig := put("jars", "big", bigJar)
	r = do(t, "GET", a+tooBig, nil, nil)
	if r.code != 403 || !strings.Contains(string(r.body), "larger than the scan limit (32KiB)") {
		t.Fatalf("archive over the cap = %d %s", r.code, r.body)
	}
	evil := put("jars", "evil", jar(t, map[string][]byte{"../../evil.sh": []byte("x")}))
	if r := do(t, "GET", b+evil, nil, nil); r.code != 403 || !strings.Contains(string(r.body), "unsafe path") {
		t.Fatalf("unsafe archive = %d %s", r.code, r.body)
	}
	if n := runs(t, count); n != 2 {
		t.Errorf("the scanner ran on unscannable archives (%d runs)", n)
	}
	// Report-only serves them.
	mustDo(t, 200, "GET", a+put("jars-report", "big", bigJar), "", nil)
	// An exception waiving the content-scan rule for the digest lets the big one through.
	exp := time.Now().Add(7 * 24 * time.Hour).UTC().Format(time.RFC3339)
	mustDo(t, 201, "POST", a+"/api/v1/vulnerabilities/exceptions", `{"repository":"jars","digest":"sha256:`+sum([]byte(bigJar))+`",
		"rules":["content-scan"],"reason":"reviewed by hand","expiresAt":"`+exp+`"}`, admin)
	eventually(t, 200, "GET", b+tooBig)

	// A failing scanner refuses archives never scanned in block mode (fail closed); report-only serves them.
	if err := os.WriteFile(trivy, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	fresh := jar(t, map[string][]byte{"lib/new.txt": []byte("new")})
	if r := do(t, "GET", a+put("jars", "fresh", fresh), nil, nil); r.code != 503 {
		t.Errorf("scan failure in block mode = %d %s", r.code, r.body)
	}
	mustDo(t, 200, "GET", a+put("jars-report", "fresh", fresh), "", nil)
	mustDo(t, 200, "GET", a+clean, "", nil) // already scanned
}
