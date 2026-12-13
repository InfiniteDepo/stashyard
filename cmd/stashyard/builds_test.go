// SPDX-License-Identifier: Apache-2.0

package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestCLIBuilds(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "none.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	c.ok("", "admin", "repos", "create", "dev", "-format", "generic", "-kind", "local")
	c.ok("", "admin", "repos", "create", "prod", "-format", "generic", "-kind", "local")
	for _, p := range []string{"app/7/app.tgz", "app/7/app.sbom.json"} {
		req, _ := http.NewRequest(http.MethodPut, base+"/generic/dev/"+p, strings.NewReader(p))
		req.Header.Set("Authorization", "Bearer "+c.env["STASHYARD_TOKEN"])
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		if res.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s: %s", p, res.Status)
		}
	}
	sum := sha256.Sum256([]byte("app/7/app.tgz"))
	file := filepath.Join(dir, "build.yaml")
	if err := os.WriteFile(file, []byte(`startedAt: 2026-12-13T09:00:00Z
artifacts:
  - {repository: dev, path: app/7/app.tgz, digest: "sha256:`+hex.EncodeToString(sum[:])+`"}
dependencies:
  - {path: left-pad-1.3.0.tgz, digest: "sha256:`+strings.Repeat("2", 64)+`"}
`), 0o600); err != nil {
		t.Fatal(err)
	}

	c.ok("", "build", "record", "app", "7", "-f", file, "-vcs-revision", "abc123", "-ci-url", "https://ci.example.org/7",
		"-property", "branch=main")
	c.ok("", "build", "add", "app", "7", "-artifact", "dev:app/7/app.sbom.json")
	c.ok("", "build", "close", "app", "7")
	var b struct {
		Closed       bool
		Count        int
		VCSRevision  string
		Properties   map[string]string
		Dependencies []any
	}
	if err := json.Unmarshal([]byte(c.ok("", "build", "get", "app", "7")), &b); err != nil {
		t.Fatal(err)
	}
	if !b.Closed || b.Count != 2 || b.VCSRevision != "abc123" || b.Properties["branch"] != "main" || len(b.Dependencies) != 1 {
		t.Fatalf("build = %+v", b)
	}
	if out := c.ok("", "build", "list", "-name", "app"); !strings.Contains(out, `"7"`) {
		t.Errorf("list = %s", out)
	}
	if out := c.ok("", "build", "list", "-limit", "1", "-before", "1"); strings.Contains(out, `"7"`) {
		t.Errorf("list before the first build = %s", out)
	}
	out := c.ok("", "build", "promote", "app", "7", "-target", "prod", "-status", "released", "-move", "-comment", "ship it")
	if !strings.Contains(out, `"moved": 2`) {
		t.Errorf("promote = %s", out)
	}
	for _, bad := range [][]string{
		{"promote", "app", "7", "-target", "prod"},
		{"record", "app"},
		{"record", "app", "8", "-artifact", "nocolon"},
		{"add", "app", "7", "-artifact", "dev:app/7/app.tgz"}, // closed
		{"frobnicate", "app", "7"},
	} {
		if code, _, _ := c.run("", append([]string{"build"}, bad...)...); code != 1 {
			t.Errorf("build %v succeeded", bad)
		}
	}
	if out := c.ok("", "build", "delete", "app", "7"); !strings.Contains(out, "deleted build app #7") {
		t.Errorf("delete = %s", out)
	}
	if code, _, errb := c.run("", "build", "get", "app", "7"); code != 1 || !strings.Contains(errb, "404") {
		t.Errorf("get after delete: %d %s", code, errb)
	}
}
