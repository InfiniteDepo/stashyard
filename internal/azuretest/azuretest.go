// SPDX-License-Identifier: Apache-2.0

// Package azuretest fakes the Azure services Stashyard calls, for tests without an Azure account: a Microsoft
// Entra authority that issues client-credential tokens, and a Key Vault that serves secrets behind Key Vault's
// challenge authentication. Both are local HTTPS servers.
package azuretest

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/cloud"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
)

// Tenant and ClientID are the fake identity (placeholders, not real directory objects).
const (
	Tenant   = "00000000-0000-0000-0000-000000000001"
	ClientID = "00000000-0000-0000-0000-000000000002"
)

// Authority is a fake Entra authority.
type Authority struct {
	srv *httptest.Server
	// Token is returned for every request; its scope is appended, so tests can check which scope was asked for.
	Token string

	mu     sync.Mutex
	scopes []string
}

// NewAuthority starts a fake authority for the test.
func NewAuthority(t testing.TB) *Authority {
	t.Helper()
	a := &Authority{Token: "fake-entra-token"} //nolint:gosec // G101: a dummy token for a local test fake.
	// One handler, not a ServeMux: this is a test fake, not a Stashyard route (the authorization matrix lists those).
	h := func(w http.ResponseWriter, r *http.Request) {
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		switch {
		case r.Method == http.MethodGet && len(parts) == 4 && strings.Join(parts[1:], "/") == "v2.0/.well-known/openid-configuration":
			base := a.srv.URL + "/" + parts[0]
			w.Header().Set("Content-Type", "application/json")
			_ = json.NewEncoder(w).Encode(map[string]any{
				"token_endpoint":         base + "/oauth2/v2.0/token",
				"authorization_endpoint": base + "/oauth2/v2.0/authorize",
				"issuer":                 base + "/v2.0",
			})
		case r.Method == http.MethodPost && len(parts) == 4 && strings.Join(parts[1:], "/") == "oauth2/v2.0/token":
			a.token(w, r)
		default:
			http.NotFound(w, r)
		}
	}
	a.srv = httptest.NewTLSServer(http.HandlerFunc(h))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *Authority) token(w http.ResponseWriter, r *http.Request) {
	if err := r.ParseForm(); err != nil || r.Form.Get("client_id") != ClientID || r.Form.Get("grant_type") != "client_credentials" {
		http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
		return
	}
	a.mu.Lock()
	a.scopes = append(a.scopes, r.Form.Get("scope"))
	a.mu.Unlock()
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(map[string]any{
		"token_type": "Bearer", "expires_in": 3600, "ext_expires_in": 3600,
		"access_token": a.Token,
	})
}

// Credential returns a client-secret credential that signs in at the fake authority.
func (a *Authority) Credential(t testing.TB) azcore.TokenCredential {
	t.Helper()
	opts := &azidentity.ClientSecretCredentialOptions{DisableInstanceDiscovery: true}
	opts.Cloud = cloud.Configuration{ActiveDirectoryAuthorityHost: a.srv.URL + "/"}
	opts.Transport = a.srv.Client()
	cred, err := azidentity.NewClientSecretCredential(Tenant, ClientID, "fake-client-secret", opts)
	if err != nil {
		t.Fatal(err)
	}
	return cred
}

// Scopes lists the scopes tokens were issued for.
func (a *Authority) Scopes() []string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return append([]string(nil), a.scopes...)
}

// KeyVault is a fake vault.
type KeyVault struct {
	srv   *httptest.Server
	token string
	// Secrets maps "name" (current version) and "name/version" to values.
	Secrets map[string]string
}

// NewKeyVault starts a fake vault that accepts bearer tokens equal to token.
func NewKeyVault(t testing.TB, token string, secrets map[string]string) *KeyVault {
	t.Helper()
	kv := &KeyVault{token: token, Secrets: secrets}
	kv.srv = httptest.NewTLSServer(http.HandlerFunc(kv.serve))
	t.Cleanup(kv.srv.Close)
	return kv
}

// URL is the vault URL, as in a secret identifier.
func (kv *KeyVault) URL() string { return kv.srv.URL }

// Client trusts the vault's test certificate.
func (kv *KeyVault) Client() *http.Client { return kv.srv.Client() }

func (kv *KeyVault) serve(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	auth := r.Header.Get("Authorization")
	if auth == "" {
		// Key Vault's challenge: the client learns the tenant and scope, gets a token and retries.
		w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer authorization="https://login.example.org/%s", resource="https://vault.azure.net"`, Tenant))
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"Unauthorized","message":"AKV10000: Request is missing a Bearer or PoP token."}}`))
		return
	}
	if auth != "Bearer "+kv.token {
		w.WriteHeader(http.StatusUnauthorized)
		_, _ = w.Write([]byte(`{"error":{"code":"Unauthorized","message":"AKV10032: Invalid issuer."}}`))
		return
	}
	name, ok := strings.CutPrefix(r.URL.Path, "/secrets/")
	if r.Method != http.MethodGet || !ok || r.URL.Query().Get("api-version") == "" {
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":{"code":"BadParameter","message":"unsupported request"}}`))
		return
	}
	name = strings.TrimSuffix(name, "/")
	v, ok := kv.Secrets[name]
	if !ok {
		w.WriteHeader(http.StatusNotFound)
		_ = json.NewEncoder(w).Encode(map[string]any{"error": map[string]string{
			"code": "SecretNotFound", "message": "A secret with (name/id) " + name + " was not found in this key vault.",
		}})
		return
	}
	_ = json.NewEncoder(w).Encode(map[string]any{"value": v, "id": kv.srv.URL + "/secrets/" + name, "attributes": map[string]any{"enabled": true}})
}
