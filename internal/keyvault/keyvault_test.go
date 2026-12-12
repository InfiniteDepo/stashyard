// SPDX-License-Identifier: Apache-2.0

package keyvault_test

import (
	"context"
	"slices"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/infinitedepo/stashyard/internal/azuretest"
	"github.com/infinitedepo/stashyard/internal/keyvault"
)

func TestParse(t *testing.T) {
	for ref, want := range map[string]keyvault.Ref{
		"keyvault:https://example-vault.vault.azure.net/secrets/db-url":         {Vault: "https://example-vault.vault.azure.net", Name: "db-url"},
		"keyvault:https://example-vault.vault.azure.net/secrets/db-url/":        {Vault: "https://example-vault.vault.azure.net", Name: "db-url"},
		"keyvault:https://example-vault.vault.azure.net/secrets/db-url/0a1b2c3": {Vault: "https://example-vault.vault.azure.net", Name: "db-url", Version: "0a1b2c3"},
	} {
		got, err := keyvault.Parse(ref, "")
		if err != nil || got != want {
			t.Errorf("Parse(%q) = %+v, %v; want %+v", ref, got, err, want)
		}
	}
	for _, ref := range []string{
		"https://example-vault.vault.azure.net/secrets/db-url",         // no prefix
		"keyvault:http://example-vault.vault.azure.net/secrets/db-url", // not https
		"keyvault:https://example-vault.vault.azure.net/keys/db-url",
		"keyvault:https://example-vault.vault.azure.net/secrets/",
		"keyvault:https://example-vault.vault.azure.net/secrets/db_url",
		"keyvault:https://example-vault.vault.azure.net/secrets/a/b/c",
		"keyvault:https://example-vault.vault.azure.net/secrets/a/not-a-version",
		"keyvault:https://user@example-vault.vault.azure.net/secrets/a",
		"keyvault:https://example-vault.vault.azure.net/secrets/a?x=1",
	} {
		if _, err := keyvault.Parse(ref, ""); err == nil {
			t.Errorf("Parse(%q) accepted", ref)
		}
	}

	// Only vault domains, so a reference cannot send the node's Azure token to another host.
	for _, c := range []struct {
		host, extra string
		ok          bool
	}{
		{"example-vault.vault.azure.net", "", true},
		{"Example-Vault.VAULT.AZURE.NET", "", true},
		{"example-vault.vault.azure.net:443", "", true},
		{"example-vault.vault.azure.cn", "", true},
		{"example-vault.vault.usgovcloudapi.net", "", true},
		{"example-hsm.managedhsm.azure.net", "", true},
		{"vault.azure.net", "", false},
		{"example-vault.vault.azure.net.example.org", "", false},
		{"example-vault.vault.azure.net.", "", false},
		{"examplevault.azure.net", "", false},
		{"example-vaultvault.azure.net", "", false},
		{"registry.example.org", "", false},
		{"192.0.2.10", "", false},
		{"example-vault.vault.example.org", "vault.example.org", true},
		{"example-vault.vault.example.org", ".vault.example.org", true},
		{"vault.example.org", "vault.example.org", true},
		{"example-vault.vault.example.org.example.net", "vault.example.org", false},
		{"example-vaultvault.example.org", "vault.example.org", false},
		{"example-vault.vault.azure.net", "vault.example.org", true},
		{"192.0.2.10", "192.0.2.10", true},
	} {
		_, err := keyvault.Parse("keyvault:https://"+c.host+"/secrets/a", c.extra)
		if (err == nil) != c.ok {
			t.Errorf("host %q, extra %q: err = %v, want ok %v", c.host, c.extra, err, c.ok)
		}
	}
	if !keyvault.IsReference("keyvault:https://x") || keyvault.IsReference("https://x") {
		t.Error("IsReference")
	}
}

// TestResolve reads secrets through the Azure SDK, with a token from a fake Entra authority, from a fake vault
// that challenges first like Key Vault does.
func TestResolve(t *testing.T) {
	auth := azuretest.NewAuthority(t)
	kv := azuretest.NewKeyVault(t, auth.Token, map[string]string{"db-url": "postgres://db.example.org/stashyard", "db-url/0a1b2c3": "old"})
	opts := &azsecrets.ClientOptions{
		ClientOptions:                        policy.ClientOptions{Transport: kv.Client()},
		DisableChallengeResourceVerification: true, // the fake vault is not on vault.azure.net
	}
	r := keyvault.New(auth.Credential(t), opts, "127.0.0.1") // the fake vault's host
	ctx := context.Background()
	for ref, want := range map[string]string{
		"keyvault:" + kv.URL() + "/secrets/db-url":         "postgres://db.example.org/stashyard",
		"keyvault:" + kv.URL() + "/secrets/db-url/0a1b2c3": "old",
	} {
		if got, err := r.Resolve(ctx, ref); err != nil || got != want {
			t.Errorf("Resolve(%q) = %q, %v; want %q", ref, got, err, want)
		}
	}
	if !slices.ContainsFunc(auth.Scopes(), func(s string) bool { return strings.HasPrefix(s, "https://vault.azure.net/.default") }) {
		t.Errorf("token scopes = %v, want Key Vault's", auth.Scopes())
	}
	if _, err := r.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/missing"); err == nil || !strings.Contains(err.Error(), "SecretNotFound") {
		t.Errorf("missing secret: %v", err)
	}
	if _, err := r.Resolve(ctx, "not-a-reference"); err == nil {
		t.Error("resolved a plain value")
	}

	// A token the vault does not accept.
	auth.Token = "other-token"
	r2 := keyvault.New(auth.Credential(t), opts, "127.0.0.1")
	if _, err := r2.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/db-url"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong token: %v", err)
	}
	// Without the opt-out, the SDK refuses a challenge for another domain, as it would for a vault impersonator.
	r3 := keyvault.New(auth.Credential(t), &azsecrets.ClientOptions{ClientOptions: policy.ClientOptions{Transport: kv.Client()}}, "127.0.0.1")
	if _, err := r3.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/db-url"); err == nil {
		t.Error("accepted a challenge for another domain")
	}
	// Without the extra suffix the fake vault's host is refused before a token is asked for.
	before := len(auth.Scopes())
	r4 := keyvault.New(auth.Credential(t), opts, "")
	if _, err := r4.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/db-url"); err == nil || !strings.Contains(err.Error(), "keyVaultHostSuffix") {
		t.Errorf("vault on another domain: %v", err)
	}
	if len(auth.Scopes()) != before {
		t.Error("asked for a token for a vault on another domain")
	}
}
