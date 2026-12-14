// SPDX-License-Identifier: Apache-2.0

package main

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestCLICleanup(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "none.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))

	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(`repositories:
  - name: libs
    format: generic
    kind: local
    cleanup:
      rules:
        - {name: tmp, paths: ["tmp/**"], action: cleanup, notDownloadedFor: 1h}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("", "apply", "-f", cfgFile)
	for _, p := range []string{"tmp/a", "tmp/b", "keep/c"} {
		req, _ := http.NewRequest(http.MethodPut, base+"/generic/libs/"+p, strings.NewReader(p))
		req.Header.Set("Authorization", "Bearer "+c.env["STASHYARD_TOKEN"])
		res, err := http.DefaultClient.Do(req)
		if err != nil || res.StatusCode != http.StatusCreated {
			t.Fatalf("upload %s: %v %v", p, err, res)
		}
		_ = res.Body.Close()
	}
	// Nothing is old enough yet; a draft policy from a file previews differently.
	if out := c.ok("", "admin", "cleanup", "preview", "libs"); !strings.Contains(out, `"artifacts": 0`) {
		t.Errorf("preview: %s", out)
	}
	draft := filepath.Join(dir, "draft.json")
	if err := os.WriteFile(draft, []byte(`{"default":{"action":"cleanup","keepLatest":1}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := c.ok("", "admin", "cleanup", "preview", "libs", "-f", draft, "-limit", "5"); !strings.Contains(out, `"artifacts": 1`) {
		t.Errorf("draft preview: %s", out)
	}

	c.ok("", "admin", "cleanup", "hold", "libs", "tmp/a")
	c.ok("", "admin", "cleanup", "release", "libs", "tmp/a")
	c.ok("", "admin", "cleanup", "run", "libs")
	deadline := time.Now().Add(15 * time.Second)
	for {
		var runs struct{ Runs []struct{ State string } }
		_ = json.Unmarshal([]byte(c.ok("", "admin", "cleanup", "runs", "libs")), &runs)
		if len(runs.Runs) == 1 && runs.Runs[0].State == "succeeded" {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("run did not finish: %+v", runs)
		}
		time.Sleep(100 * time.Millisecond)
	}
	if out := c.ok("", "admin", "cleanup", "trash", "list", "libs"); !strings.Contains(out, `"entries": []`) {
		t.Errorf("trash: %s", out) // nothing was idle for an hour
	}
	if code, _, errb := c.run("", "admin", "cleanup", "trash", "restore", "libs"); code != 1 || !strings.Contains(errb, "400") {
		t.Errorf("restore without selection = %d %s", code, errb)
	}
	if out := c.ok("", "admin", "cleanup", "trash", "restore", "libs", "-all"); !strings.Contains(out, `"restored": []`) {
		t.Errorf("restore all: %s", out)
	}
	if out := c.ok("", "admin", "cleanup", "trash", "purge", "libs"); !strings.Contains(out, `"purged": 0`) {
		t.Errorf("purge: %s", out)
	}
	if code, _, errb := c.run("", "admin", "cleanup", "hold", "libs"); code != 1 || !strings.Contains(errb, "repository and a path") {
		t.Errorf("hold without path = %d %s", code, errb)
	}
}

// TestCLIDemoteFilters: demote sends its -include and -exclude patterns, checked before anything changes.
func TestCLIDemoteFilters(t *testing.T) {
	base, _ := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"USER": "admin", "STASHYARD_URL": base,
		"STASHYARD_CREDENTIALS": filepath.Join(dir, "none.json")}}
	c.env["STASHYARD_TOKEN"] = strings.TrimSpace(c.ok("initial admin password\n", "login", "-url", base, "-print"))
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte(`repositories:
  - name: libs
    format: generic
    kind: local
    local:
      replication: {enabled: true, peers: [dr]}
`), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("", "apply", "-f", cfgFile)
	code, _, errb := c.run("", "admin", "replication", "demote", "libs", "-peer", "dr", "-include", "a/**", "-exclude", "**.jar")
	if code != 1 || !strings.Contains(errb, "path patterns") {
		t.Errorf("demote with a bad exclude pattern = %d %s", code, errb)
	}
	code, _, errb = c.run("", "admin", "replication", "demote", "libs", "-peer", "dr", "-include", "a/**")
	if code != 1 || !strings.Contains(errb, "no peer dr") {
		t.Errorf("demote to an unknown peer = %d %s", code, errb)
	}
}
