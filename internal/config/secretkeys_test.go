// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func randomKey(t *testing.T) string {
	t.Helper()
	b := make([]byte, 32)
	if _, err := rand.Read(b); err != nil {
		t.Fatal(err)
	}
	return base64.StdEncoding.EncodeToString(b)
}

// TestPreviousKeys reads previous master keys and the derivation key from the file (one as a Key Vault reference),
// the environment and a _FILE, and refuses malformed ones.
func TestPreviousKeys(t *testing.T) {
	cur, p1, p2, der := randomKey(t), randomKey(t), randomKey(t), randomKey(t)
	vault := map[string]string{"keyvault:https://example-vault.vault.azure.net/secrets/old-key": p2}
	resolve := func(_ context.Context, ref string) (string, error) {
		if v, ok := vault[ref]; ok {
			return v, nil
		}
		return "", fmt.Errorf("no secret %s", ref)
	}
	path := writeFile(t, `
secrets:
  key: `+cur+`
  previousKeys:
    - `+p1+`
    - keyvault:https://example-vault.vault.azure.net/secrets/old-key
  derivationKey: `+der+`
`)
	cfg, err := LoadWith(path, base(nil), resolve)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(cfg.Secrets.PreviousKeys, []string{p1, p2}) || cfg.Secrets.DerivationKey != der {
		t.Fatalf("from the file: %+v", cfg.Secrets)
	}
	k := cfg.Secrets.Keys()
	if k.Current != cur || len(k.Previous) != 2 || k.Derivation != der {
		t.Errorf("Keys() = %+v", k)
	}

	// The environment replaces the file's list: commas, or one per line in a _FILE.
	cfg, err = LoadWith(path, base(map[string]string{"STASHYARD_SECRETS_PREVIOUS_KEYS": p2 + ", " + p1}), resolve)
	if err != nil || !slices.Equal(cfg.Secrets.PreviousKeys, []string{p2, p1}) {
		t.Errorf("from the environment: %v, %v", cfg.Secrets.PreviousKeys, err)
	}
	f := filepath.Join(t.TempDir(), "previous")
	if err := os.WriteFile(f, []byte(p1+"\n"+p2+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err = LoadWith(path, base(map[string]string{"STASHYARD_SECRETS_PREVIOUS_KEYS_FILE": f,
		"STASHYARD_SECRETS_DERIVATION_KEY": cur}), resolve)
	if err != nil || !slices.Equal(cfg.Secrets.PreviousKeys, []string{p1, p2}) || cfg.Secrets.DerivationKey != cur {
		t.Errorf("from a _FILE: %v, %q, %v", cfg.Secrets.PreviousKeys, cfg.Secrets.DerivationKey, err)
	}

	for _, c := range []struct {
		env  map[string]string
		want string
	}{
		{map[string]string{"STASHYARD_SECRETS_PREVIOUS_KEYS": p1}, "need secrets.key"},
		{map[string]string{"STASHYARD_SECRETS_DERIVATION_KEY": p1}, "need secrets.key"},
		{map[string]string{"STASHYARD_SECRETS_KEY": cur, "STASHYARD_SECRETS_PREVIOUS_KEYS": p1 + ",not-a-key"}, "secrets.previousKeys[1]"},
		{map[string]string{"STASHYARD_SECRETS_KEY": "c2hvcnQ="}, "secrets.key"},
		{map[string]string{"STASHYARD_SECRETS_KEY": cur, "STASHYARD_SECRETS_DERIVATION_KEY": "x"}, "secrets.derivationKey"},
	} {
		_, err := Load("", base(c.env))
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%v: error %v, want %q", c.env, err, c.want)
		}
	}
}
