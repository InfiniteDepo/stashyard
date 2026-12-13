// SPDX-License-Identifier: Apache-2.0

package main

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"log/slog"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/secret"
)

func TestCLIRewrap(t *testing.T) {
	ctx := context.Background()
	key := func() string {
		b := make([]byte, 32)
		_, _ = rand.Read(b)
		return base64.StdEncoding.EncodeToString(b)
	}
	k1, k2, k3 := key(), key(), key()
	id1, _ := secret.KeyID(k1)
	id2, _ := secret.KeyID(k2)

	// A remote repository whose password is sealed with k1.
	cfg := config.Default()
	cfg.Node.ID = "cli-test"
	cfg.Database.URL = dbtest.URL(t)
	cfg.Storage.Filesystem.Path = t.TempDir()
	cfg.Secrets.Key = k1
	cfg.Vulnerabilities.OSV.URL = ""
	a, err := app.New(ctx, cfg, slog.New(slog.DiscardHandler))
	if err != nil {
		t.Fatal(err)
	}
	pw := "upstream-password"
	if _, err := a.Repos.Create(ctx, &repo.Repository{Name: "upstream", Format: "generic", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://registry.example.org/files", Username: "u", Password: &pw}}); err != nil {
		t.Fatal(err)
	}
	a.Close()

	c := cli{t: t, env: map[string]string{"STASHYARD_DATABASE_URL": cfg.Database.URL,
		"STASHYARD_STORAGE_PATH": cfg.Storage.Filesystem.Path, "STASHYARD_SECRETS_KEY": k2,
		"STASHYARD_SECRETS_PREVIOUS_KEYS": k1}}
	out := c.ok("", "admin", "rewrap", "-dry-run")
	for _, want := range []string{"current key: " + id2, "previous keys: " + id1, "to rewrap", "1 on key " + id1, "without -dry-run"} {
		if !strings.Contains(out, want) {
			t.Errorf("dry run output lacks %q:\n%s", want, out)
		}
	}
	out = c.ok("", "admin", "rewrap", "-batch-size", "1")
	if !strings.Contains(out, "No stored secret needs a previous key") {
		t.Errorf("rewrap output:\n%s", out)
	}
	if out := c.ok(k1+"\n", "admin", "key-id"); strings.TrimSpace(out) != id1 {
		t.Errorf("key-id = %q, want %s", out, id1)
	}
	if root, _ := secret.DerivationRoot(k1); strings.TrimSpace(c.ok(k1+"\n", "admin", "derivation-key")) != root {
		t.Error("derivation-key")
	}

	// With neither key, the value is reported and the command fails.
	c.env["STASHYARD_SECRETS_KEY"], c.env["STASHYARD_SECRETS_PREVIOUS_KEYS"] = k3, ""
	code, out, errb := c.run("", "admin", "rewrap")
	if code != 1 || !strings.Contains(out, "failed: repository upstream: remote password") || !strings.Contains(out, id2) ||
		!strings.Contains(errb, "could not be re-wrapped") {
		t.Errorf("rewrap without the key = %d:\n%s\n%s", code, out, errb)
	}
	if code, _, errb := c.run("", "admin", "rewrap", "extra"); code != 1 || !strings.Contains(errb, "usage") {
		t.Errorf("extra argument = %d %s", code, errb)
	}
}
