// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
)

// startNode runs a node in-process and returns its URL and database URL.
func startNode(t *testing.T) (string, string) {
	t.Helper()
	return startNodeWith(t, nil)
}

// startNodeWith is startNode with changes to the node's configuration.
func startNodeWith(t *testing.T, change func(*config.Config)) (string, string) {
	t.Helper()
	dbURL := dbtest.URL(t)
	cfg := config.Default()
	cfg.Node.ID = "cli-test"
	cfg.Database.URL = dbURL
	cfg.Storage.Filesystem.Path = t.TempDir()
	cfg.Auth.InitialAdmin.Password = "initial admin password"
	cfg.Vulnerabilities.OSV.URL = ""
	if change != nil {
		change(&cfg)
	}
	a, err := app.New(context.Background(), cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan error, 1)
	go func() { done <- a.Run(ctx, ln) }()
	t.Cleanup(func() {
		cancel()
		if err := <-done; err != nil {
			t.Errorf("node shutdown: %v", err)
		}
	})
	<-a.Bus.Ready()
	return "http://" + ln.Addr().String(), dbURL
}

type cli struct {
	t   *testing.T
	env map[string]string
}

func (c cli) run(input string, args ...string) (int, string, string) {
	c.t.Helper()
	stdin = strings.NewReader(input)
	defer func() { stdin = os.Stdin }()
	var out, errb bytes.Buffer
	code := run(context.Background(), args, &out, &errb, envMap(c.env))
	return code, out.String(), errb.String()
}

func (c cli) ok(input string, args ...string) string {
	c.t.Helper()
	code, out, errb := c.run(input, args...)
	if code != 0 {
		c.t.Fatalf("stashyard %v = %d: %s", args, code, errb)
	}
	return out
}

func TestCLILoginAdminAndApply(t *testing.T) {
	url, dbURL := startNode(t)
	dir := t.TempDir()
	c := cli{t: t, env: map[string]string{"STASHYARD_CREDENTIALS": filepath.Join(dir, "credentials.json"), "USER": "admin"}}

	if code, _, errb := c.run("wrong password\n", "login", "-url", url); code != 1 || !strings.Contains(errb, "sign-in failed") {
		t.Errorf("bad login = %d %s", code, errb)
	}
	out := c.ok("initial admin password\n", "login", "-url", url, "-expires", "30d")
	if !strings.Contains(out, "Signed in to "+url+" as admin") {
		t.Errorf("login output %q", out)
	}
	if fi, err := os.Stat(filepath.Join(dir, "credentials.json")); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("credentials file: %v %v", err, fi)
	}

	c.ok("user password long enough\n", "admin", "users", "create", "-password-stdin", "-email", "owner@example.com", "dana")
	c.ok("", "admin", "groups", "put", "-members", "dana", "-external-names", "idp-devs", "devs")
	c.ok("", "admin", "groups", "put", "-members", "dana", "-description", "developers", "devs")
	c.ok("", "admin", "users", "create", "-service", "-owner-group", "devs", "builder")
	target := filepath.Join(dir, "target.yaml")
	if err := os.WriteFile(target, []byte("name: devs-all\nrepositories: [\"*\"]\ngrants:\n  - group: devs\n    actions: [read]\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c.ok("", "admin", "permissions", "put", "-f", target)

	var view struct {
		Repositories []any `json:"repositories"`
	}
	cfgFile := filepath.Join(dir, "config.yaml")
	if err := os.WriteFile(cfgFile, []byte("repositories:\n  - name: libs\n    format: generic\n    kind: local\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if out := c.ok("", "apply", "-f", cfgFile); !strings.Contains(out, "repository/libs") {
		t.Errorf("apply output %q", out)
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "users", "permissions", "dana")), &view); err != nil || len(view.Repositories) != 1 {
		t.Errorf("permissions view %v %+v", err, view)
	}
	var users struct {
		Users []struct{ Username, Kind string }
	}
	if err := json.Unmarshal([]byte(c.ok("", "admin", "users", "list")), &users); err != nil || len(users.Users) != 3 {
		t.Errorf("users = %+v %v", users, err)
	}
	c.ok("", "admin", "users", "disable", "dana")
	if out := c.ok("", "admin", "users", "get", "dana"); !strings.Contains(out, `"disabled": true`) {
		t.Errorf("disabled user: %s", out)
	}
	c.ok("", "admin", "users", "enable", "dana")

	var tokens struct{ Tokens []struct{ ID int64 } }
	if err := json.Unmarshal([]byte(c.ok("", "admin", "tokens", "list", "-owner", "admin", "-expiring-within", "31d")), &tokens); err != nil || len(tokens.Tokens) != 1 {
		t.Fatalf("tokens = %+v %v", tokens, err)
	}
	if out := c.ok("", "admin", "audit", "-format", "csv", "-action", "group"); !strings.Contains(out, "group.create") || !strings.Contains(out, "group.update") {
		t.Errorf("audit csv: %s", out)
	}
	c.ok("", "admin", "groups", "list")
	c.ok("", "admin", "permissions", "get", "devs-all")
	c.ok("", "admin", "permissions", "delete", "devs-all")
	if code, _, errb := c.run("", "admin", "groups", "delete", "devs"); code != 1 || !strings.Contains(errb, "409") {
		t.Errorf("delete group owning a service account = %d %s", code, errb)
	}
	c.ok("", "admin", "users", "delete", "builder")
	c.ok("", "admin", "groups", "delete", "devs")
	if code, _, errb := c.run("", "admin", "frobnicate", "x"); code != 1 || !strings.Contains(errb, "unknown admin command") {
		t.Errorf("unknown command = %d %s", code, errb)
	}
	if out := c.ok("", "admin", "help"); !strings.Contains(out, "reset-password") {
		t.Errorf("help: %s", out)
	}

	// Revoking the CLI's own key ends its access.
	c.ok("", "admin", "tokens", "revoke", strings.TrimSpace(jsonNum(tokens.Tokens[0].ID)))
	if code, _, errb := c.run("", "admin", "users", "list"); code != 1 || !strings.Contains(errb, "401") {
		t.Errorf("after revoke = %d %s", code, errb)
	}

	// Break-glass: reset the admin's password through the database, then sign in with it.
	c.env["STASHYARD_DATABASE_URL"] = dbURL
	if out := c.ok("brand new admin password\n", "admin", "reset-password", "admin"); !strings.Contains(out, "reset the password of admin") {
		t.Errorf("reset output %q", out)
	}
	c.ok("brand new admin password\n", "login", "-url", url, "-print")
	if out := c.ok("another admin password\n", "admin", "reset-password", "rescue"); !strings.Contains(out, "created admin rescue") {
		t.Errorf("reset unknown user %q", out)
	}
}

func jsonNum(n int64) string { b, _ := json.Marshal(n); return string(b) }

func TestCLIClientErrors(t *testing.T) {
	c := cli{t: t, env: map[string]string{"STASHYARD_CREDENTIALS": filepath.Join(t.TempDir(), "none.json")}}
	if code, _, errb := c.run("", "admin", "users", "list"); code != 1 || !strings.Contains(errb, "no server") {
		t.Errorf("no server = %d %s", code, errb)
	}
	if code, _, errb := c.run("", "apply"); code != 1 || !strings.Contains(errb, "usage") {
		t.Errorf("apply without file = %d %s", code, errb)
	}
	if code, _, errb := c.run("", "login"); code != 1 || !strings.Contains(errb, "-url") {
		t.Errorf("login without url = %d %s", code, errb)
	}
	if code, out, _ := c.run("", "admin"); code != 1 || !strings.Contains(out, "Usage") {
		t.Errorf("admin without command = %d", code)
	}
}
