// SPDX-License-Identifier: Apache-2.0

package config

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"

	"github.com/infinitedepo/stashyard/internal/azuretest"
	"github.com/infinitedepo/stashyard/internal/keyvault"
)

// TestKeyVaultReferences loads secrets referenced from the file and the environment from a fake Key Vault, with a
// token from a fake Entra authority, through the Azure SDK.
func TestKeyVaultReferences(t *testing.T) {
	auth := azuretest.NewAuthority(t)
	kv := azuretest.NewKeyVault(t, auth.Token, map[string]string{
		"database-url":       "postgres://stashyard@db.example.org/stashyard",
		"ldap-bind-password": "bind-secret",
		"oidc-secret":        "oidc-secret-value",
		"github-secret":      "github-secret-value",
		"smtp-password":      "smtp-secret",
	})
	var calls int
	vault := keyvault.New(auth.Credential(t), &azsecrets.ClientOptions{
		ClientOptions:                        policy.ClientOptions{Transport: kv.Client()},
		DisableChallengeResourceVerification: true,
	}, "127.0.0.1")
	resolve := func(ctx context.Context, ref string) (string, error) {
		calls++
		return vault.Resolve(ctx, ref)
	}
	ref := func(name string) string { return "keyvault:" + kv.URL() + "/secrets/" + name }

	path := writeFile(t, `
server:
  publicURL: https://registry.example.org
auth:
  ldap:
    url: ldaps://ldap.example.org
    userBaseDN: dc=example,dc=org
    bindDN: cn=stashyard,dc=example,dc=org
    bindPassword: `+ref("ldap-bind-password")+`
  oidc:
    - name: entra
      issuer: https://login.example.org/tenant/v2.0
      clientID: stashyard
      clientSecret: `+ref("oidc-secret")+`
  github:
    - clientID: stashyard-app
      clientSecret: `+ref("github-secret")+`
      allowedOrganizations: [example-org]
smtp:
  host: smtp.example.org
  from: stashyard@example.org
  password: `+ref("smtp-password")+`
`)
	cfg, err := LoadWith(path, env(map[string]string{
		"STASHYARD_DATABASE_URL":  ref("database-url"),
		"STASHYARD_SMTP_USERNAME": ref("smtp-password"), // the same reference twice is read once
	}), resolve)
	if err != nil {
		t.Fatal(err)
	}
	for _, c := range [][2]string{
		{cfg.Database.URL, "postgres://stashyard@db.example.org/stashyard"},
		{cfg.Auth.LDAP.BindPassword, "bind-secret"},
		{cfg.Auth.OIDC[0].ClientSecret, "oidc-secret-value"},
		{cfg.Auth.GitHub[0].ClientSecret, "github-secret-value"},
		{cfg.SMTP.Password, "smtp-secret"},
		{cfg.SMTP.Username, "smtp-secret"},
	} {
		if c[0] != c[1] {
			t.Errorf("resolved %q, want %q", c[0], c[1])
		}
	}
	if calls != 5 {
		t.Errorf("resolver called %d times, want 5", calls)
	}

	// A missing secret fails the load and names the setting.
	_, err = LoadWith("", base(map[string]string{"STASHYARD_SECRETS_KEY": ref("missing")}), resolve)
	if err == nil || !strings.Contains(err.Error(), "secrets.key") || !strings.Contains(err.Error(), "SecretNotFound") {
		t.Errorf("missing secret: %v", err)
	}
	// Without references, no resolver is needed (or created).
	if _, err := LoadWith("", base(nil), func(context.Context, string) (string, error) {
		return "", errors.New("called")
	}); err != nil {
		t.Errorf("no references: %v", err)
	}
	// A malformed reference is reported, not used as a value.
	_, err = LoadWith("", base(map[string]string{"STASHYARD_METRICS_TOKEN": "keyvault:vault/secret"}), vault.Resolve)
	if err == nil || !strings.Contains(err.Error(), "metrics.token") {
		t.Errorf("malformed reference: %v", err)
	}
	// The default resolver only reads from vault domains, or from the configured extra suffix.
	_, err = LoadWith("", base(map[string]string{"STASHYARD_METRICS_TOKEN": "keyvault:https://registry.example.org/secrets/a"}), nil)
	if err == nil || !strings.Contains(err.Error(), "metrics.token") || !strings.Contains(err.Error(), "keyVaultHostSuffix") {
		t.Errorf("reference to another domain: %v", err)
	}
	cfg, err = LoadWith("", base(map[string]string{"STASHYARD_METRICS_TOKEN": ref("smtp-password"),
		"STASHYARD_KEYVAULT_HOST_SUFFIX": "127.0.0.1"}), resolve)
	if err != nil || cfg.Secrets.KeyVaultHostSuffix != "127.0.0.1" || cfg.Metrics.Token != "smtp-secret" {
		t.Errorf("extra suffix: %v", err)
	}
}
