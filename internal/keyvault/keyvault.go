// SPDX-License-Identifier: Apache-2.0

// Package keyvault reads secrets from Azure Key Vault for configuration values written as references
// (requirements §10): "keyvault:https://<vault>.vault.azure.net/secrets/<name>[/<version>]", the secret identifier
// the Azure portal shows. The node signs in with its Azure identity (workload identity on AKS, a managed identity
// on a VM, or the other sources of azidentity.DefaultAzureCredential), which needs the "Key Vault Secrets User" role
// on the vault. The vault must be on a Key Vault or Managed HSM domain of an Azure cloud (HostSuffixes), or under
// one extra suffix the operator configures, so that a reference cannot send the node's Azure token elsewhere.
package keyvault

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"strings"
	"sync"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// Prefix marks a configuration value that is a Key Vault secret reference.
const Prefix = "keyvault:"

// IsReference reports whether a configuration value is a Key Vault reference.
func IsReference(v string) bool { return strings.HasPrefix(v, Prefix) }

// HostSuffixes are the vault domains of the Azure public, China and US Government clouds and Managed HSM.
var HostSuffixes = []string{"vault.azure.net", "vault.azure.cn", "vault.usgovcloudapi.net", "managedhsm.azure.net"}

// allowedHost reports whether host is a subdomain of one of HostSuffixes, or extra or a subdomain of it.
func allowedHost(host, extra string) bool {
	host = strings.ToLower(host)
	for _, s := range HostSuffixes {
		if strings.HasSuffix(host, "."+s) && len(host) > len(s)+1 {
			return true
		}
	}
	extra = strings.ToLower(strings.Trim(extra, "."))
	return extra != "" && (host == extra || strings.HasSuffix(host, "."+extra))
}

var (
	secretName    = regexp.MustCompile(`^[0-9A-Za-z-]{1,127}$`)
	secretVersion = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)
)

// Ref is a parsed reference.
type Ref struct {
	// Vault is the vault URL, e.g. "https://example-vault.vault.azure.net".
	Vault   string
	Name    string
	Version string // empty for the current version
}

// Parse reads a reference. The vault's host must be under one of HostSuffixes or under extraSuffix (empty for
// none), e.g. a private cloud's vault domain.
func Parse(ref, extraSuffix string) (Ref, error) {
	raw, ok := strings.CutPrefix(ref, Prefix)
	if !ok {
		return Ref{}, fmt.Errorf("%q is not a Key Vault reference (%s<secret URL>)", ref, Prefix)
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return Ref{}, fmt.Errorf("key vault reference %q must be %shttps://<vault>.vault.azure.net/secrets/<name>[/<version>]", ref, Prefix)
	}
	if !allowedHost(u.Hostname(), extraSuffix) {
		return Ref{}, fmt.Errorf("key vault reference %q is not on a Key Vault domain (%s); set "+
			"secrets.keyVaultHostSuffix for another", ref, strings.Join(HostSuffixes, ", "))
	}
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	if len(parts) < 2 || len(parts) > 3 || parts[0] != "secrets" || !secretName.MatchString(parts[1]) {
		return Ref{}, fmt.Errorf("key vault reference %q must name a secret: .../secrets/<name>[/<version>]", ref)
	}
	r := Ref{Vault: "https://" + u.Host, Name: parts[1]}
	if len(parts) == 3 {
		if !secretVersion.MatchString(parts[2]) {
			return Ref{}, fmt.Errorf("key vault reference %q has an invalid version", ref)
		}
		r.Version = parts[2]
	}
	return r, nil
}

// Resolver reads referenced secrets, with one client per vault.
type Resolver struct {
	cred  azcore.TokenCredential
	opts  *azsecrets.ClientOptions
	extra string

	mu      sync.Mutex
	clients map[string]*azsecrets.Client
}

// New returns a Resolver. A nil credential uses azidentity.DefaultAzureCredential, created at the first
// reference; opts may be nil. extraSuffix allows vaults under one more domain (see Parse).
func New(cred azcore.TokenCredential, opts *azsecrets.ClientOptions, extraSuffix string) *Resolver {
	return &Resolver{cred: cred, opts: opts, extra: extraSuffix, clients: map[string]*azsecrets.Client{}}
}

func (r *Resolver) client(vault string) (*azsecrets.Client, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if c, ok := r.clients[vault]; ok {
		return c, nil
	}
	if r.cred == nil {
		cred, err := azidentity.NewDefaultAzureCredential(nil)
		if err != nil {
			return nil, fmt.Errorf("azure identity for key vault: %w", err)
		}
		r.cred = cred
	}
	c, err := azsecrets.NewClient(vault, r.cred, r.opts)
	if err != nil {
		return nil, err
	}
	r.clients[vault] = c
	return c, nil
}

// Resolve returns the value of the referenced secret.
func (r *Resolver) Resolve(ctx context.Context, ref string) (string, error) {
	p, err := Parse(ref, r.extra)
	if err != nil {
		return "", err
	}
	c, err := r.client(p.Vault)
	if err != nil {
		return "", err
	}
	resp, err := c.GetSecret(ctx, p.Name, p.Version, nil)
	if err != nil {
		var re *azcore.ResponseError
		if errors.As(err, &re) {
			return "", fmt.Errorf("key vault secret %s in %s: %s (HTTP %d)", p.Name, p.Vault, re.ErrorCode, re.StatusCode)
		}
		return "", fmt.Errorf("key vault secret %s in %s: %w", p.Name, p.Vault, err)
	}
	if resp.Value == nil {
		return "", fmt.Errorf("key vault secret %s in %s has no value", p.Name, p.Vault)
	}
	return *resp.Value, nil
}
