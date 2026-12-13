// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// adoOrgID stands in for an Azure DevOps organization id; the issuer is https://vstoken.dev.azure.com/<org id>.
const adoOrgID = "00000000-0000-0000-0000-0000000000a0"

// entraTenant stands in for a Microsoft Entra tenant id.
const entraTenant = "00000000-0000-0000-0000-000000000001"

// fakeAzureDevOps is an OIDC issuer whose URL has a path, under which discovery and the keys are served: the Azure
// DevOps issuer of an organization (https://vstoken.dev.azure.com/<org id>), or the Microsoft Entra issuer of a
// tenant (https://login.microsoftonline.com/<tenant id>/v2.0).
type fakeAzureDevOps struct {
	*httptest.Server
	key  *rsa.PrivateKey
	path string
}

func newFakeAzureDevOps(t *testing.T) *fakeAzureDevOps { return newFakeIssuerAt(t, adoOrgID) }

func newFakeIssuerAt(t *testing.T, path string) *fakeAzureDevOps {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeAzureDevOps{key: key, path: path}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	mux.HandleFunc("/"+path+"/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.issuer(), "jwks_uri": f.issuer() + "/.well-known/jwks",
			"subject_types_supported": []string{"public"}, "response_types_supported": []string{"id_token"},
			"claims_supported":                      []string{"sub", "aud", "exp", "iat", "iss", "nbf"},
			"id_token_signing_alg_values_supported": []string{"RS256"}, "scopes_supported": []string{"openid"},
		})
	})
	mux.HandleFunc("/"+path+"/.well-known/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "ado-1", Algorithm: "RS256", Use: "sig"}}})
	})
	return f
}

func (f *fakeAzureDevOps) issuer() string { return f.URL + "/" + f.path }

// token returns an OIDC token shaped like those of a workload identity federation service connection with the
// Azure DevOps issuer: sub sc://<organization>/<project>/<service connection>, the fixed audience
// api://AzureADTokenExchange, and no other identifying claims.
func (f *fakeAzureDevOps) token(t *testing.T, sub string, edit func(map[string]any)) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithType("JWT").WithHeader("kid", "ado-1"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	claims := map[string]any{"iss": f.issuer(), "sub": sub, "aud": "api://AzureADTokenExchange",
		"iat": now.Unix(), "nbf": now.Unix(), "exp": now.Add(10 * time.Minute).Unix()}
	if edit != nil {
		edit(claims)
	}
	raw, err := jwt.Signed(signer).Claims(claims).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// TestCIExchangeAzureDevOps exchanges Azure DevOps pipeline OIDC tokens (docs/configuration.md, Keyless CI).
func TestCIExchangeAzureDevOps(t *testing.T) {
	ado := newFakeAzureDevOps(t)
	store := iam.NewStore(dbtest.New(t), nil)
	ctx := context.Background()
	if _, err := store.CreateGroup(ctx, &iam.Group{Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ado-publisher", Kind: iam.KindService, OwnerGroup: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutTrustRule(ctx, &iam.TrustRule{Name: "ado-release", Issuer: ado.issuer(),
		Audience: "api://AzureADTokenExchange", Claims: map[string]string{"sub": "sc://example-org/example-project/stashyard"},
		ServiceAccount: "ado-publisher", Repositories: []string{"libs-release"}, TokenLifetime: iam.Duration(time.Hour)}); err != nil {
		t.Fatal(err)
	}
	// One rule for every service connection of a project, by pattern.
	if _, err := store.PutTrustRule(ctx, &iam.TrustRule{Name: "ado-read", Issuer: ado.issuer(),
		Audience: "api://AzureADTokenExchange", Claims: map[string]string{"sub": "sc://example-org/read-only-project/*"},
		ServiceAccount: "ado-publisher", ReadOnly: true}); err != nil {
		t.Fatal(err)
	}
	ex := NewCIExchange(store, ado.Client())

	res, err := ex.Exchange(ctx, ado.token(t, "sc://example-org/example-project/stashyard", nil))
	if err != nil {
		t.Fatal(err)
	}
	if res.Rule.Name != "ado-release" || res.Token.Owner != "ado-publisher" || res.Token.ReadOnly ||
		res.Subject != "sc://example-org/example-project/stashyard" {
		t.Errorf("issued %+v by %s", res.Token, res.Rule.Name)
	}
	if res, err := ex.Exchange(ctx, ado.token(t, "sc://example-org/read-only-project/any-connection", nil)); err != nil ||
		res.Rule.Name != "ado-read" || !res.Token.ReadOnly {
		t.Errorf("project pattern: %v %+v", err, res)
	}

	for name, raw := range map[string]string{
		"other connection":   ado.token(t, "sc://example-org/example-project/other", nil),
		"other organization": ado.token(t, "sc://other-org/example-project/stashyard", nil),
		"nested project":     ado.token(t, "sc://example-org/read-only-project/a/b", nil),
		"other audience":     ado.token(t, "sc://example-org/example-project/stashyard", func(c map[string]any) { c["aud"] = "https://registry.example.org" }),
		"expired":            ado.token(t, "sc://example-org/example-project/stashyard", func(c map[string]any) { c["exp"] = time.Now().Add(-time.Minute).Unix() }),
		// An issuer no rule names is refused, whatever the token: here an Entra-issued token, as the rules above
		// trust only the Azure DevOps issuer. (Entra-issued tokens with a matching rule: see the test below.)
		"issuer without a rule": ado.token(t, "/eid1/c/pub/t/00000000-0000-0000-0000-000000000001/a/00000000-0000-0000-0000-000000000002/sc/"+adoOrgID+"/00000000-0000-0000-0000-000000000003",
			func(c map[string]any) {
				c["iss"] = "https://login.microsoftonline.com/00000000-0000-0000-0000-000000000001/v2.0"
			}),
	} {
		if _, err := ex.Exchange(ctx, raw); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s: %v, want untrusted", name, err)
		}
	}
}

// TestCIExchangeAzureDevOpsEntraIssuer: newer service connections get tokens from the Microsoft Entra issuer of the
// tenant, with subject <Entra prefix>/sc/<organization id>/<service connection id>. Their shape works too.
func TestCIExchangeAzureDevOpsEntraIssuer(t *testing.T) {
	entra := newFakeIssuerAt(t, entraTenant+"/v2.0")
	store := iam.NewStore(dbtest.New(t), nil)
	ctx := context.Background()
	if _, err := store.CreateGroup(ctx, &iam.Group{Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "ado-publisher", Kind: iam.KindService, OwnerGroup: "ci"}); err != nil {
		t.Fatal(err)
	}
	const connection = "00000000-0000-0000-0000-000000000003"
	if _, err := store.PutTrustRule(ctx, &iam.TrustRule{Name: "ado-entra", Issuer: entra.issuer(),
		Audience: "api://AzureADTokenExchange", Claims: map[string]string{"sub": "**/sc/" + adoOrgID + "/" + connection},
		ServiceAccount: "ado-publisher"}); err != nil {
		t.Fatal(err)
	}
	ex := NewCIExchange(store, entra.Client())
	sub := "/eid1/c/pub/t/" + entraTenant + "/a/00000000-0000-0000-0000-000000000002/sc/" + adoOrgID + "/"
	if _, err := ex.Exchange(ctx, entra.token(t, sub+connection, nil)); err != nil {
		t.Errorf("Entra-issued token: %v", err)
	}
	if _, err := ex.Exchange(ctx, entra.token(t, sub+"00000000-0000-0000-0000-000000000004", nil)); !errors.Is(err, ErrUntrusted) {
		t.Errorf("another service connection: %v", err)
	}
}
