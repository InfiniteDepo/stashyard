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
		got, err := keyvault.Parse(ref)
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
		if _, err := keyvault.Parse(ref); err == nil {
			t.Errorf("Parse(%q) accepted", ref)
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
	r := keyvault.New(auth.Credential(t), opts)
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
	r2 := keyvault.New(auth.Credential(t), opts)
	if _, err := r2.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/db-url"); err == nil || !strings.Contains(err.Error(), "401") {
		t.Errorf("wrong token: %v", err)
	}
	// Without the opt-out, the SDK refuses a challenge for another domain, as it would for a vault impersonator.
	r3 := keyvault.New(auth.Credential(t), &azsecrets.ClientOptions{ClientOptions: policy.ClientOptions{Transport: kv.Client()}})
	if _, err := r3.Resolve(ctx, "keyvault:"+kv.URL()+"/secrets/db-url"); err == nil {
		t.Error("accepted a challenge for another domain")
	}
}
