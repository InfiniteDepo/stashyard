// SPDX-License-Identifier: Apache-2.0

package vuln

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestParseTrivy(t *testing.T) {
	report := `{"SchemaVersion":2,"Results":[
	  {"Target":"debian 12","Vulnerabilities":[
	    {"VulnerabilityID":"CVE-2026-0002","PkgName":"libb","InstalledVersion":"2.0","Severity":"MEDIUM"},
	    {"VulnerabilityID":"CVE-2026-0001","PkgName":"liba","InstalledVersion":"1.0","FixedVersion":"1.1, 2.1",
	     "Severity":"HIGH","Title":"flaw","References":["https://example.org/1"],"CVSS":{"nvd":{"V3Score":7.5}}}]},
	  {"Target":"app","Vulnerabilities":[
	    {"VulnerabilityID":"CVE-2026-0001","PkgName":"liba-dev","InstalledVersion":"1.0","FixedVersion":"1.1",
	     "Severity":"CRITICAL","CVSS":{"ghsa":{"V3Score":9.1}}},
	    {"VulnerabilityID":"CVE-2026-0003","PkgName":"libc","InstalledVersion":"3","Severity":"WEIRD"}]},
	  {"Target":"empty"}]}`
	f, err := parseTrivy([]byte(report))
	if err != nil {
		t.Fatal(err)
	}
	if len(f) != 3 {
		t.Fatalf("findings = %+v", f)
	}
	top := f[0]
	if top.ID != "CVE-2026-0001" || top.Severity != Critical || top.Score != 9.1 ||
		strings.Join(top.Fixed, "|") != "liba 1.1|liba 2.1|liba-dev 1.1" || top.Summary != "flaw (in liba 1.0, liba-dev 1.0)" ||
		len(top.Refs) != 1 {
		t.Errorf("merged finding = %+v", top)
	}
	if f[1].ID != "CVE-2026-0002" || f[1].Severity != Medium || len(f[1].Fixed) != 0 || f[1].Summary != "in libb 2.0" {
		t.Errorf("second = %+v", f[1])
	}
	if f[2].Severity != Unknown {
		t.Errorf("unknown severity = %+v", f[2])
	}
	if _, err := parseTrivy([]byte("not json")); err == nil {
		t.Error("bad report accepted")
	}
}

func TestWriteLayout(t *testing.T) {
	dir := t.TempDir()
	d := func(c string) string { return "sha256:" + strings.Repeat(c, 64) }
	img := &Image{Digest: d("a"), MediaType: imageMediaTypes[0], Manifest: []byte("{}"), Blobs: []string{d("b"), d("b"), d("c")},
		Open: func(_ context.Context, digest string) (io.ReadCloser, error) {
			return io.NopCloser(strings.NewReader("blob " + digest)), nil
		}}
	if err := writeLayout(context.Background(), dir, img); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"oci-layout", "index.json", "blobs/sha256/" + strings.Repeat("a", 64), "blobs/sha256/" + strings.Repeat("c", 64)} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Error(err)
		}
	}
	index, _ := os.ReadFile(filepath.Join(dir, "index.json")) // #nosec G304 -- test file
	if !strings.Contains(string(index), d("a")) || !strings.Contains(string(index), `"size":2`) {
		t.Errorf("index.json = %s", index)
	}
	img.Blobs = []string{"sha256:../../etc"}
	if err := writeLayout(context.Background(), t.TempDir(), img); err == nil {
		t.Error("invalid digest written")
	}
}

func TestTrivyRefreshDB(t *testing.T) {
	dir := t.TempDir()
	log := filepath.Join(dir, "calls")
	script := filepath.Join(dir, "trivy")
	if err := os.WriteFile(script, []byte("#!/bin/sh\necho \"$*\" >> "+log+"\n"), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	calls := func() string { b, _ := os.ReadFile(log); return string(b) } // #nosec G304 -- test file

	tv := &Trivy{Path: script, CacheDir: dir}
	for range 3 {
		if err := tv.RefreshDB(context.Background()); err != nil {
			t.Fatal(err)
		}
	}
	if c := calls(); strings.Count(c, "--download-db-only") != 1 || strings.Count(c, "--download-java-db-only") != 1 {
		t.Errorf("refreshes ran %q, want each database once until it is due", c)
	}
	tv.stateMu.Lock()
	tv.refreshed = time.Now().Add(-dbMaxAge)
	tv.stateMu.Unlock()
	_ = tv.RefreshDB(context.Background())
	if c := calls(); strings.Count(c, "--download-db-only") != 2 {
		t.Errorf("a due refresh did not run: %q", c)
	}

	// A Trivy server and offline installs keep their own databases.
	_ = os.Remove(log)
	for _, other := range []*Trivy{{Path: script, Server: "http://192.0.2.10:4954"}, {Path: script, Offline: true}} {
		_ = other.RefreshDB(context.Background())
	}
	if c := calls(); c != "" {
		t.Errorf("server or offline mode downloaded: %q", c)
	}

	// A failed refresh with no database is an error; with one, scans go on with it and it is retried later.
	failing := filepath.Join(dir, "failing")
	if err := os.WriteFile(failing, []byte("#!/bin/sh\nexit 1\n"), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	empty := t.TempDir()
	if err := (&Trivy{Path: failing, CacheDir: empty}).RefreshDB(context.Background()); err == nil {
		t.Error("a failed first download was not reported")
	}
	if err := os.MkdirAll(filepath.Join(empty, "db"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(empty, "db", "trivy.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := (&Trivy{Path: failing, CacheDir: empty}).RefreshDB(context.Background()); err != nil {
		t.Errorf("a failed refresh with a database present: %v", err)
	}
}

func TestTrivyEnvironment(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "env")
	script := filepath.Join(dir, "trivy")
	if err := os.WriteFile(script, []byte("#!/bin/sh\nenv > "+out+"\n"), 0o700); err != nil { // #nosec G306 -- test executable
		t.Fatal(err)
	}
	t.Setenv("STASHYARD_SECRETS_KEY", "do-not-pass")
	t.Setenv("STASHYARD_DATABASE_URL", "postgres://do-not-pass")
	t.Setenv("HTTPS_PROXY", "http://proxy.example:3128")
	t.Setenv("no_proxy", "internal.example")
	t.Setenv("TRIVY_DB_REPOSITORY", "mirror.example/trivy-db")
	if _, err := (&Trivy{Path: script, CacheDir: dir}).run(context.Background(), "image", "--download-db-only"); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(out) // #nosec G304 -- test file
	if err != nil {
		t.Fatal(err)
	}
	env := string(b)
	for _, gone := range []string{"STASHYARD_SECRETS_KEY", "STASHYARD_DATABASE_URL", "do-not-pass"} {
		if strings.Contains(env, gone) {
			t.Errorf("Trivy saw %s:\n%s", gone, env)
		}
	}
	for _, kept := range []string{"HTTPS_PROXY=http://proxy.example:3128", "no_proxy=internal.example",
		"TRIVY_DB_REPOSITORY=mirror.example/trivy-db", "PATH="} {
		if !strings.Contains(env, kept) {
			t.Errorf("Trivy did not see %s:\n%s", kept, env)
		}
	}
}

func TestTrivyEnvAllowList(t *testing.T) {
	env := []string{"PATH=/bin", "DOCKER_CONFIG=/d", "GITHUB_TOKEN=g", "AWS_REGION=r", "AZURE_CLIENT_ID=a",
		"GOOGLE_APPLICATION_CREDENTIALS=/g", "TRIVY_INSECURE=true", "STASHYARD_SECRETS_KEY=s", "DATABASE_URL=d",
		"Path=C:\\Windows", "SystemRoot=C:\\Windows", "LOCALAPPDATA=C:\\l", "UserProfile=C:\\u", "TEMP=C:\\t",
		"TMP=C:\\t", "Https_Proxy=http://p", "aws_profile=x"}
	got := func(windows bool) map[string]bool {
		m := map[string]bool{}
		for _, kv := range trivyEnv(env, windows) {
			k, _, _ := strings.Cut(kv, "=")
			m[k] = true
		}
		return m
	}
	unix := got(false)
	for _, k := range []string{"PATH", "DOCKER_CONFIG", "GITHUB_TOKEN", "AWS_REGION", "AZURE_CLIENT_ID",
		"GOOGLE_APPLICATION_CREDENTIALS", "TRIVY_INSECURE"} {
		if !unix[k] {
			t.Errorf("Unix: %s not passed", k)
		}
	}
	for _, k := range []string{"STASHYARD_SECRETS_KEY", "DATABASE_URL", "Path", "SystemRoot", "LOCALAPPDATA",
		"UserProfile", "TEMP", "TMP", "Https_Proxy", "aws_profile"} {
		if unix[k] {
			t.Errorf("Unix: %s passed", k)
		}
	}
	win := got(true)
	for _, k := range []string{"PATH", "Path", "SystemRoot", "LOCALAPPDATA", "UserProfile", "TEMP", "TMP",
		"Https_Proxy", "aws_profile", "GITHUB_TOKEN"} {
		if !win[k] {
			t.Errorf("Windows: %s not passed", k)
		}
	}
	for _, k := range []string{"STASHYARD_SECRETS_KEY", "DATABASE_URL"} {
		if win[k] {
			t.Errorf("Windows: %s passed", k)
		}
	}
}
