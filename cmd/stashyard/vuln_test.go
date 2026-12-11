// SPDX-License-Identifier: Apache-2.0

package main

import (
	"archive/zip"
	"bytes"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIVulnerabilities(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "none.json")}}
	key := strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	c.env["STASHYARD_TOKEN"] = key

	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	w, err := zw.Create("GHSA-test-0001.json")
	if err != nil {
		t.Fatal(err)
	}
	_, _ = w.Write([]byte(`{"id":"GHSA-test-0001","aliases":["CVE-2026-0001"],"modified":"2026-11-01T00:00:00Z",` +
		`"summary":"Problem in left-pad","database_specific":{"severity":"HIGH"},"affected":[{"package":` +
		`{"ecosystem":"npm","name":"left-pad"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"1.3.1"}]}]}]}`))
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	export := filepath.Join(dir, "all.zip")
	if err := os.WriteFile(export, buf.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := c.ok("", "admin", "vuln", "import", "-feed", "npm", "-f", export); !strings.Contains(out, `"advisories": 1`) {
		t.Errorf("import: %s", out)
	}
	if out := c.ok("", "admin", "vuln", "status"); !strings.Contains(out, `"npm"`) {
		t.Errorf("status: %s", out)
	}
	if out := c.ok("", "admin", "vuln", "advisory", "CVE-2026-0001"); !strings.Contains(out, "GHSA-test-0001") {
		t.Errorf("advisory: %s", out)
	}
	if out := c.ok("", "admin", "vuln", "package", "pkg:npm/left-pad@1.3.0"); !strings.Contains(out, "GHSA-test-0001") {
		t.Errorf("package: %s", out)
	}

	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("repositories:\n  - name: libs\n    format: generic\n    kind: local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("", "apply", "-f", cfgFile)
	req, _ := http.NewRequest(http.MethodPut, base+"/generic/libs/left-pad-1.3.0.tgz", strings.NewReader("content"))
	req.Header.Set("Authorization", "Bearer "+key)
	req.Header.Set("X-Stashyard-Package", "pkg:npm/left-pad@1.3.0")
	res, err := http.DefaultClient.Do(req)
	if err != nil || res.StatusCode != http.StatusCreated {
		t.Fatalf("upload: %v %v", err, res)
	}
	_ = res.Body.Close()

	if out := c.ok("", "admin", "vuln", "check", "libs", "left-pad-1.3.0.tgz"); !strings.Contains(out, `"blocked": true`) {
		t.Errorf("check: %s", out)
	}
	var e struct{ ID int64 }
	out := c.ok("", "admin", "vuln", "exceptions", "create", "-repository", "libs", "-package", "pkg:npm/left-pad",
		"-advisories", "CVE-2026-0001", "-reason", "not reachable", "-expires", "7d")
	if err := json.Unmarshal([]byte(out), &e); err != nil || e.ID == 0 {
		t.Fatalf("exception: %v %s", err, out)
	}
	if out := c.ok("", "admin", "vuln", "check", "libs", "left-pad-1.3.0.tgz"); !strings.Contains(out, `"blocked": false`) {
		t.Errorf("check with exception: %s", out)
	}
	if out := c.ok("", "admin", "vuln", "exceptions", "list"); !strings.Contains(out, "not reachable") {
		t.Errorf("exceptions list: %s", out)
	}
	c.ok("", "admin", "vuln", "exceptions", "get", jsonNum(e.ID))
	c.ok("", "admin", "vuln", "exceptions", "delete", jsonNum(e.ID))
	if code, _, errb := c.run("", "admin", "vuln", "exceptions", "create", "-repository", "libs", "-package",
		"pkg:npm/left-pad", "-advisories", "*", "-reason", "x", "-expires", "900d"); code != 1 || !strings.Contains(errb, "400") {
		t.Errorf("too long exception = %d %s", code, errb)
	}
	c.ok("", "admin", "vuln", "report", "libs")
	if out := c.ok("", "admin", "vuln", "report", "libs", "-format", "csv"); !strings.HasPrefix(out, "path,") {
		t.Errorf("csv report: %q", out)
	}
	if out := c.ok("", "admin", "vuln", "sbom", "libs", "-format", "spdx"); !strings.Contains(out, "SPDX-2.3") {
		t.Errorf("spdx: %s", out)
	}
	if out := c.ok("", "admin", "vuln", "sbom", "libs"); !strings.Contains(out, "CycloneDX") {
		t.Errorf("cyclonedx: %s", out)
	}
	if code, _, errb := c.run("", "admin", "vuln", "import", "-feed", "npm"); code != 1 || !strings.Contains(errb, "-f") {
		t.Errorf("import without file = %d %s", code, errb)
	}
}
