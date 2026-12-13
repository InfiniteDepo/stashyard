// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"log/slog"
	"net"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/app"
	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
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

// rotation is one database and storage, on which nodes with different secrets configurations start.
type rotation struct {
	t       *testing.T
	dbURL   string
	dataDir string
}

func (r rotation) config(id string, keys config.Secrets) config.Config {
	cfg := config.Default()
	cfg.Node.ID = id
	cfg.Database.URL = r.dbURL
	cfg.Database.MaxConns = 10
	cfg.Storage.Filesystem.Path = r.dataDir
	cfg.Auth.BootstrapToken = token
	cfg.Server.ShutdownTimeout = 5 * time.Second
	cfg.Vulnerabilities.OSV.URL = ""
	cfg.Secrets = keys
	return cfg
}

// start runs a node with keys, or returns the error app.New fails with.
func (r rotation) start(id string, keys config.Secrets) (*node, error) {
	t := r.t
	t.Helper()
	a, err := app.New(context.Background(), r.config(id, keys), slog.New(slog.DiscardHandler))
	if err != nil {
		return nil, err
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
	return &node{url: "http://" + ln.Addr().String(), app: a}, nil
}

func (r rotation) mustStart(id string, keys config.Secrets) *node {
	r.t.Helper()
	n, err := r.start(id, keys)
	if err != nil {
		r.t.Fatalf("node %s: %v", id, err)
	}
	return n
}

// TestMasterKeyRotation rotates the master key the way docs/how-to/rotate-master-key.md does, with nodes of the
// successive configurations running side by side on one database: the new key is added as a previous key, then
// made current with the old key's derivation key, then everything is re-wrapped and the old key removed. Secrets
// written at any stage stay readable by the nodes that should read them, the apt and rpm signing keys never
// change, and nodes whose configuration would lose a secret or change the derived keys refuse to start.
func TestMasterKeyRotation(t *testing.T) {
	ctx := context.Background()
	r := rotation{t: t, dbURL: dbtest.URL(t), dataDir: filepath.Join(t.TempDir(), "data")}
	oldKey, newKey := randomKey(t), randomKey(t)
	newID, _ := secret.KeyID(newKey)
	oldRoot, err := secret.DerivationRoot(oldKey)
	if err != nil {
		t.Fatal(err)
	}

	n0 := r.mustStart("node-0", config.Secrets{Key: oldKey})
	createRepo(t, n0.url, `{"name":"apt-local","format":"apt","kind":"local","anonymousRead":true}`)
	createRepo(t, n0.url, `{"name":"rpm-local","format":"rpm","kind":"local","anonymousRead":true}`)
	signingKeys := func(n *node) (apt, rpm []byte) {
		t.Helper()
		return mustDo(t, 200, "GET", n.url+"/apt/apt-local/key.gpg", "", nil).body,
			mustDo(t, 200, "GET", n.url+"/rpm/rpm-local/repodata/repomd.xml.key", "", nil).body
	}
	aptKey, rpmKey := signingKeys(n0)
	sameSigningKeys := func(n *node) {
		t.Helper()
		apt, rpm := signingKeys(n)
		if !bytes.Equal(apt, aptKey) || !bytes.Equal(rpm, rpmKey) {
			t.Errorf("node %s: the apt or rpm signing key changed", n.app.Config.Node.ID)
		}
	}
	pw := map[string]string{}
	store := func(n *node, name string) {
		t.Helper()
		p := "password-of-" + name
		if _, err := n.app.Repos.Create(ctx, &repo.Repository{Name: name, Format: "generic", Kind: repo.Remote,
			Remote: &repo.RemoteConfig{URL: "https://registry.example.org/files", Username: "u", Password: &p}}); err != nil {
			t.Fatal(err)
		}
		pw[name] = p
	}
	readAll := func(n *node) {
		t.Helper()
		for name, want := range pw {
			rp, err := n.app.Repos.Get(ctx, name)
			if err != nil {
				t.Fatal(err)
			}
			if got, err := n.app.Repos.Box().Open(rp.Remote.SealedPassword()); err != nil || got != want {
				t.Errorf("node %s reads %s: %q, %v", n.app.Config.Node.ID, name, got, err)
			}
		}
	}
	store(n0, "via-0")

	// (a) The new key as a previous key: nothing changes yet.
	na := r.mustStart("node-a", config.Secrets{Key: oldKey, PreviousKeys: []string{newKey}})
	store(na, "via-a")

	// (b) The new key current: without the old key's derivation key, the derived keys would change.
	_, err = r.start("node-b0", config.Secrets{Key: newKey, PreviousKeys: []string{oldKey}})
	var dc *rewrap.DerivationChangedError
	if !errors.As(err, &dc) || !strings.Contains(err.Error(), "stashyard admin derivation-key") {
		t.Fatalf("a node whose derived keys would change started, or failed unclearly: %v", err)
	}
	nb := r.mustStart("node-b", config.Secrets{Key: newKey, PreviousKeys: []string{oldKey}, DerivationKey: oldRoot})
	store(nb, "via-b")
	readAll(na) // a node from step (a) reads what a node from step (b) sealed with the new key
	readAll(nb)
	sameSigningKeys(nb)

	// (c) Rewrap, then everything is on the new key, as every node sees it.
	rep, err := nb.app.Secrets.Rewrap(ctx, rewrap.Options{})
	if err != nil || rep.Rewrapped() != 2 {
		t.Fatalf("rewrap = %+v, %v", rep, err)
	}
	for _, n := range []*node{n0, na, nb} {
		if st, err := n.app.Secrets.Status(ctx); err != nil || st.ByKey[newID] != 3 || len(st.ByKey) != 1 || st.Unreadable != 0 {
			t.Errorf("status from %s = %+v, %v", n.app.Config.Node.ID, st, err)
		}
	}
	readAll(na)
	readAll(nb)

	// (d) The old key removed: a node still configured with it alone refuses to start, naming the key it lacks.
	_, err = r.start("node-old", config.Secrets{Key: oldKey})
	var mk *rewrap.MissingKeysError
	if !errors.As(err, &mk) || mk.Counts[newID] != 3 || !strings.Contains(err.Error(), newID) ||
		!strings.Contains(err.Error(), "secrets.previousKeys") {
		t.Fatalf("a node without the key in use started, or failed unclearly: %v", err)
	}
	nd := r.mustStart("node-d", config.Secrets{Key: newKey, DerivationKey: oldRoot})
	readAll(nd)
	sameSigningKeys(nd)

	// The old master key as the derivation key is still accepted (read as a master key), with a warning.
	nl := r.mustStart("node-legacy", config.Secrets{Key: newKey, DerivationKey: oldKey})
	sameSigningKeys(nl)
}
