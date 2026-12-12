// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestCLIRepos(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}

	c.ok("", "admin", "repos", "create", "libs", "-format", "npm", "-kind", "local", "-description", "our packages")
	c.ok("", "admin", "repos", "create", "npmjs", "-format", "npm", "-kind", "remote", "-upstream", "https://registry.example.org/")
	c.ok("", "admin", "repos", "create", "-f", file("virt.yaml", "name: npm\nformat: npm\nkind: virtual\nvirtual:\n  members: [libs, npmjs]\n"))
	// A virtual repository of a virtual one; its name sorts first, so an export lists it before its member.
	c.ok("", "admin", "repos", "create", "all-npm", "-format", "npm", "-kind", "virtual", "-members", "npm,libs")
	for _, bad := range [][]string{
		{"create", "x", "-format", "npm"},
		{"create", "x", "-format", "npm", "-kind", "remote"},
		{"get"},
		{"update", "libs"},
		{"frobnicate"},
	} {
		if code, _, _ := c.run("", append([]string{"admin", "repos"}, bad...)...); code != 1 {
			t.Errorf("repos %v succeeded", bad)
		}
	}
	if code, _, errb := c.run("", "admin", "repos", "get", "ghost"); code != 1 || !strings.Contains(errb, "404") {
		t.Errorf("get of a missing repository: %d %s", code, errb)
	}

	// update merges: nested fields change one by one, the rest stays.
	c.ok("", "admin", "repos", "update", "npmjs", "-f", file("ttl.yaml", "remote:\n  metadataTTL: 10m\nanonymousRead: true\n"))
	var got struct {
		Description   string
		AnonymousRead bool
		Remote        struct{ URL, MetadataTTL string }
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "repos", "get", "npmjs")), &got); err != nil {
		t.Fatal(err)
	}
	if !got.AnonymousRead || got.Remote.URL != "https://registry.example.org/" || got.Remote.MetadataTTL != "10m0s" {
		t.Errorf("after update: %+v", got)
	}
	if code, _, errb := c.run("", "admin", "repos", "update", "npmjs", "-f", file("rename.yaml", "name: other\n")); code != 1 ||
		!strings.Contains(errb, "rename") {
		t.Errorf("rename by update: %d %s", code, errb)
	}
	if out := c.ok("", "admin", "repos", "get", "libs", "-format", "yaml"); !strings.Contains(out, "description: our packages") {
		t.Errorf("get as YAML: %s", out)
	}

	// export, delete everything, import: the same repositories come back.
	export := filepath.Join(dir, "repos.yaml")
	c.ok("", "admin", "repos", "export", "-o", export)
	data, err := os.ReadFile(export) //nolint:gosec // G304: the test's own file
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "createdAt") || !strings.Contains(string(data), "repositories:") {
		t.Errorf("export: %s", data)
	}
	before := c.ok("", "admin", "repos", "list")
	for _, r := range []string{"all-npm", "npm", "libs", "npmjs"} {
		c.ok("", "admin", "repos", "delete", r)
	}
	if out := c.ok("", "admin", "repos", "list"); strings.Contains(out, "libs") {
		t.Fatalf("repositories left after delete: %s", out)
	}
	if out := c.ok("", "admin", "repos", "import", "-f", export); !strings.Contains(out, "repository/all-npm") {
		t.Errorf("import: %s", out)
	}
	strip := func(s string) any {
		var v struct{ Repositories []map[string]any }
		if err := json.Unmarshal([]byte(s), &v); err != nil {
			t.Fatal(err)
		}
		for _, r := range v.Repositories {
			delete(r, "createdAt")
			delete(r, "updatedAt")
		}
		return v
	}
	if after := c.ok("", "admin", "repos", "list"); !reflect.DeepEqual(strip(before), strip(after)) {
		t.Errorf("after the round trip:\n%s\nwant\n%s", after, before)
	}
	// Virtual repositories that include each other are refused before anything is applied.
	cycle := file("cycle.yaml", "repositories:\n"+
		"  - {name: c1, format: npm, kind: virtual, virtual: {members: [c2]}}\n"+
		"  - {name: c2, format: npm, kind: virtual, virtual: {members: [c1]}}\n"+
		"  - {name: c3, format: npm, kind: local}\n")
	if code, _, errb := c.run("", "admin", "repos", "import", "-f", cycle); code != 1 || !strings.Contains(errb, "include each other") {
		t.Errorf("cycle: %d %s", code, errb)
	}
	if code, _, _ := c.run("", "admin", "repos", "get", "c3"); code != 1 {
		t.Error("a refused document was partly applied")
	}
	// Importing again replaces in place; a document with more than repositories is refused.
	if out := c.ok("", "admin", "repos", "import", "-f", export); !strings.Contains(out, `"updated"`) {
		t.Errorf("second import: %s", out)
	}
	if code, _, errb := c.run("", "admin", "repos", "import", "-f", file("mixed.yaml", "groups:\n  - name: g\nrepositories: []\n")); code != 1 ||
		!strings.Contains(errb, "more than repositories") {
		t.Errorf("mixed document: %d %s", code, errb)
	}
}
