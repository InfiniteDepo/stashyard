// SPDX-License-Identifier: Apache-2.0

package keyvault

import (
	"net/url"
	"strings"
	"testing"
)

// FuzzParse checks that an accepted reference always names an https vault without credentials, a query or a
// path, on a vault domain (or under the extra suffix), and a valid secret name.
func FuzzParse(f *testing.F) {
	for _, s := range []string{
		"keyvault:https://example-vault.vault.azure.net/secrets/db-url",
		"keyvault:https://example-vault.vault.azure.net/secrets/db-url/0a1b2c3",
		"keyvault:https://user@example-vault.vault.azure.net/secrets/a",
		"keyvault:https://example-vault.vault.azure.net/secrets/a?x=1",
		"keyvault:https://[::1]:443/secrets/a",
		"keyvault:http://x/secrets/a",
		"keyvault:",
		"keyvault:https://example-vault.vault.azure.net.example.org/secrets/a",
		"keyvault:https://example-vault.vault.example.org/secrets/a",
		"keyvault:https://vault.azure.net/secrets/a",
		"keyvault:https://example-vault.VAULT.AZURE.NET:443/secrets/a",
	} {
		f.Add(s)
	}
	const extra = "vault.example.org"
	f.Fuzz(func(t *testing.T, ref string) {
		for _, suffix := range []string{"", extra} {
			r, err := Parse(ref, suffix)
			if err != nil {
				continue
			}
			u, err := url.Parse(r.Vault)
			if err != nil || u.Scheme != "https" || u.Host == "" || u.User != nil || u.RawQuery != "" || (u.Path != "" && u.Path != "/") {
				t.Fatalf("Parse(%q) accepted vault %q", ref, r.Vault)
			}
			host := strings.ToLower(u.Hostname())
			ok := suffix != "" && (host == suffix || strings.HasSuffix(host, "."+suffix))
			for _, s := range HostSuffixes {
				ok = ok || (strings.HasSuffix(host, "."+s) && host != "."+s)
			}
			if !ok {
				t.Fatalf("Parse(%q, %q) accepted host %q", ref, suffix, host)
			}
			if !secretName.MatchString(r.Name) || (r.Version != "" && !secretVersion.MatchString(r.Version)) || strings.Contains(r.Name, "/") {
				t.Fatalf("Parse(%q) accepted name %q, version %q", ref, r.Name, r.Version)
			}
		}
	})
}
