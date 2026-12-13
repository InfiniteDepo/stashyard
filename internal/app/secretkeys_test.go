// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/rewrap"
	"github.com/infinitedepo/stashyard/internal/secret"
)

func randomKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// TestMasterKeyRotation rotates the master key across two nodes, the way docs/how-to/rotate-master-key.md does:
// mid-roll, one node seals with the new key and the other with the old one, and each opens both; a rewrap from
// either moves everything to the new key; a node started without a key stored secrets need refuses to start,
// naming it; once rewrapped, a node with the new key alone starts.
func TestMasterKeyRotation(t *testing.T) {
	ctx := context.Background()
	oldKey, newKey := randomKey(t), randomKey(t)
	oldID, _ := secret.KeyID(oldKey)
	newID, _ := secret.KeyID(newKey)
	nodes := clusterWith(t, 2, func(c *config.Config) {
		if c.Node.ID == "node-a" {
			c.Secrets.Key, c.Secrets.PreviousKeys = newKey, []string{oldKey}
		} else {
			c.Secrets.Key, c.Secrets.PreviousKeys = oldKey, []string{newKey}
		}
	})
	a, b := nodes[0].app, nodes[1].app
	pw := map[string]string{"via-a": "password-a", "via-b": "password-b"}
	for name, n := range map[string]*app.App{"via-a": a, "via-b": b} {
		p := pw[name]
		if _, err := n.Repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Remote,
			Remote: &repo.RemoteConfig{URL: "https://registry.example.org/files", Username: "u", Password: &p}}); err != nil {
			t.Fatal(err)
		}
	}
	readAll := func(n *app.App) {
		t.Helper()
		for name, want := range pw {
			r, err := n.Repos.Get(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			got, err := n.Repos.Box().Open(r.Remote.SealedPassword())
			if err != nil || got != want {
				t.Errorf("node %s reads %s: %q, %v", n.Config.Node.ID, name, got, err)
			}
		}
	}
	readAll(a)
	readAll(b)
	if st, err := a.Secrets.Status(ctx); err != nil || st.ByKey[oldID] != 1 || st.ByKey[newID] != 1 {
		t.Fatalf("status mid-roll = %+v, %v", st, err)
	}

	rep, err := a.Secrets.Rewrap(ctx, rewrap.Options{})
	if err != nil || rep.Rewrapped() != 1 {
		t.Fatalf("rewrap = %+v, %v", rep, err)
	}
	if st, _ := b.Secrets.Status(ctx); st.ByKey[newID] != 2 || len(st.ByKey) != 1 {
		t.Errorf("status after rewrap, from the other node = %+v", st)
	}
	readAll(a)
	readAll(b)

	log := slog.New(slog.DiscardHandler)
	cfg := a.Config
	cfg.Node.ID = "node-c"
	cfg.Secrets.Key, cfg.Secrets.PreviousKeys = oldKey, nil
	_, err = app.New(ctx, cfg, log)
	var mk *rewrap.MissingKeysError
	if !errors.As(err, &mk) || mk.Counts[newID] != 2 || !strings.Contains(err.Error(), newID) ||
		!strings.Contains(err.Error(), "secrets.previousKeys") {
		t.Fatalf("a node without the key in use started, or failed unclearly: %v", err)
	}

	cfg.Node.ID = "node-d"
	cfg.Secrets.Key = newKey
	d, err := app.New(ctx, cfg, log)
	if err != nil {
		t.Fatalf("a node with the new key alone: %v", err)
	}
	readAll(d)
	d.Close()
}
