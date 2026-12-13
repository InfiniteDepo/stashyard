// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestProviderConfig refuses invalid single sign-on settings at startup, naming the provider and the problem.
func TestProviderConfig(t *testing.T) {
	dir := t.TempDir()
	write := func(name, content string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	notPEM := write("not.pem", "not a certificate")
	badMeta := write("idp.xml", "<not-metadata")
	const idpURL = "https://idp.example.org/metadata" // fetched at the first login, not at startup
	opts := Options{PublicURL: "https://registry.example.org/", Key: make([]byte, 32), Store: iam.NewStore(nil, nil)}

	if s, err := New(Options{}, nil, nil, nil); err != nil || len(s.Providers()) != 0 {
		t.Errorf("no providers: %v", err)
	}
	for name, c := range map[string]struct {
		opts  Options
		saml  []SAMLConfig
		wants string
	}{
		"short key":      {Options{PublicURL: opts.PublicURL, Key: []byte("short")}, []SAMLConfig{{Name: "corp"}}, "secrets.key"},
		"no public URL":  {Options{Key: opts.Key}, []SAMLConfig{{Name: "corp"}}, "server.publicURL"},
		"bad name":       {opts, []SAMLConfig{{Name: "Corp IdP", IDPMetadataFile: badMeta}}, "name must be"},
		"no metadata":    {opts, []SAMLConfig{{Name: "corp"}}, "exactly one of"},
		"both metadata":  {opts, []SAMLConfig{{Name: "corp", IDPMetadataURL: "https://idp.example.org/md", IDPMetadataFile: badMeta}}, "exactly one of"},
		"duplicate name": {opts, []SAMLConfig{{Name: "corp", IDPMetadataURL: idpURL}, {Name: "corp", IDPMetadataURL: idpURL}}, "used twice"},
		"cert alone":     {opts, []SAMLConfig{{Name: "corp", IDPMetadataFile: badMeta, CertificateFile: notPEM}}, "both certificateFile and keyFile"},
		"bad key pair":   {opts, []SAMLConfig{{Name: "corp", IDPMetadataFile: badMeta, CertificateFile: notPEM, KeyFile: notPEM}}, "key pair"},
		"missing file":   {opts, []SAMLConfig{{Name: "corp", IDPMetadataFile: filepath.Join(dir, "missing.xml")}}, "missing.xml"},
		"bad metadata":   {opts, []SAMLConfig{{Name: "corp", IDPMetadataFile: badMeta}}, "identity provider metadata"},
	} {
		_, err := New(c.opts, nil, c.saml, nil)
		if err == nil || !strings.Contains(err.Error(), c.wants) {
			t.Errorf("%s: err = %v, want %q", name, err, c.wants)
		}
	}
}
