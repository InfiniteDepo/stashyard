// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"encoding/xml"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"sync"
	"time"

	"github.com/crewjam/saml"
	"github.com/crewjam/saml/samlsp"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// SAMLConfig configures a SAML 2.0 identity provider (Entra ID, ADFS, Okta, Keycloak, Shibboleth and others).
// Register <publicURL>/api/v1/auth/saml/<name>/metadata with the identity provider; it lists the entity id and the
// assertion consumer service URL.
type SAMLConfig struct {
	Name        string `yaml:"name"`
	DisplayName string `yaml:"displayName"`
	// IDPMetadataURL or IDPMetadataFile locate the identity provider's metadata.
	IDPMetadataURL  string `yaml:"idpMetadataURL"`
	IDPMetadataFile string `yaml:"idpMetadataFile"`
	// CertificateFile and KeyFile (PEM) let Stashyard sign requests and decrypt encrypted assertions. Optional.
	CertificateFile string `yaml:"certificateFile"`
	KeyFile         string `yaml:"keyFile"`
	// Attribute names (Name or FriendlyName) to read. The username defaults to the NameID.
	UsernameAttribute string `yaml:"usernameAttribute"`
	EmailAttribute    string `yaml:"emailAttribute"`
	NameAttribute     string `yaml:"nameAttribute"`
	GroupsAttribute   string `yaml:"groupsAttribute"`
	// SCIMUserNameAttribute names the attribute whose value equals the userName SCIM provisioning gives the user
	// (docs/how-to/scim.md); by default the NameID does.
	SCIMUserNameAttribute string `yaml:"scimUserNameAttribute"`
}

type samlProvider struct {
	s   *SSO
	cfg SAMLConfig

	mu sync.Mutex
	sp *saml.ServiceProvider
}

func newSAML(s *SSO, c SAMLConfig) (*samlProvider, error) {
	if !providerNameRE.MatchString(c.Name) {
		return nil, errors.New("name must be 1-32 characters of a-z, 0-9 and '-'")
	}
	if (c.IDPMetadataURL == "") == (c.IDPMetadataFile == "") {
		return nil, errors.New("set exactly one of idpMetadataURL and idpMetadataFile")
	}
	if c.DisplayName == "" {
		c.DisplayName = c.Name
	}
	if c.EmailAttribute == "" {
		c.EmailAttribute = "email"
	}
	if c.NameAttribute == "" {
		c.NameAttribute = "displayName"
	}
	if c.GroupsAttribute == "" {
		c.GroupsAttribute = "groups"
	}
	p := &samlProvider{s: s, cfg: c}
	base := s.opts.PublicURL + "/api/v1/auth/saml/" + c.Name
	meta, _ := url.Parse(base + "/metadata")
	acs, _ := url.Parse(base + "/acs")
	sp := &saml.ServiceProvider{
		EntityID:          meta.String(),
		MetadataURL:       *meta,
		AcsURL:            *acs,
		HTTPClient:        s.opts.HTTPClient,
		AllowIDPInitiated: false,
		ReplayCache:       replayCache{pool: s.opts.Store.Pool()},
	}
	if (c.CertificateFile == "") != (c.KeyFile == "") {
		return nil, errors.New("set both certificateFile and keyFile, or neither")
	}
	if c.CertificateFile != "" {
		pair, err := tls.LoadX509KeyPair(c.CertificateFile, c.KeyFile)
		if err != nil {
			return nil, fmt.Errorf("load service provider key pair: %w", err)
		}
		cert, err := x509.ParseCertificate(pair.Certificate[0])
		if err != nil {
			return nil, err
		}
		signer, ok := pair.PrivateKey.(crypto.Signer)
		if !ok {
			return nil, errors.New("the service provider key cannot sign")
		}
		sp.Key, sp.Certificate = signer, cert
		if rk, ok := pair.PrivateKey.(*rsa.PrivateKey); ok {
			sp.DecryptionKeys = []*rsa.PrivateKey{rk}
		}
	}
	if c.IDPMetadataFile != "" {
		data, err := os.ReadFile(c.IDPMetadataFile)
		if err != nil {
			return nil, err
		}
		if sp.IDPMetadata, err = samlsp.ParseMetadata(data); err != nil {
			return nil, fmt.Errorf("parse identity provider metadata: %w", err)
		}
	}
	p.sp = sp
	return p, nil
}

// provider returns the service provider, fetching the identity provider's metadata on first use.
func (p *samlProvider) provider(ctx context.Context) (*saml.ServiceProvider, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.sp.IDPMetadata != nil {
		return p.sp, nil
	}
	u, err := url.Parse(p.cfg.IDPMetadataURL)
	if err != nil {
		return nil, err
	}
	md, err := samlsp.FetchMetadata(ctx, p.s.opts.HTTPClient, *u)
	if err != nil {
		return nil, fmt.Errorf("fetch identity provider metadata: %w", err)
	}
	p.sp.IDPMetadata = md
	return p.sp, nil
}

func (s *SSO) samlMetadata(w http.ResponseWriter, r *http.Request) {
	p, ok := s.saml[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	sp, err := p.provider(r.Context())
	if err != nil {
		// The SP metadata does not need the IdP's; serve it anyway so the IdP can be configured first.
		sp = p.sp
	}
	b, err := xml.MarshalIndent(sp.Metadata(), "", "  ")
	if err != nil {
		http.Error(w, httpx.Message(w, p.s.opts.Logger, http.StatusInternalServerError, err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/samlmetadata+xml")
	_, _ = w.Write(b)
}

func (s *SSO) samlLogin(w http.ResponseWriter, r *http.Request) {
	p, ok := s.saml[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	method := "saml:" + p.cfg.Name
	sp, err := p.provider(r.Context())
	if err != nil {
		s.fail(w, r, method, "", err)
		return
	}
	req, err := sp.MakeAuthenticationRequest(sp.GetSSOBindingLocation(saml.HTTPRedirectBinding), saml.HTTPRedirectBinding, saml.HTTPPostBinding)
	if err != nil {
		s.fail(w, r, method, "", err)
		return
	}
	relay := randomString()
	dest, err := req.Redirect(relay, sp)
	if err != nil {
		s.fail(w, r, method, "", err)
		return
	}
	s.setState(w, loginState{Provider: method, State: req.ID, Nonce: relay, ReturnTo: returnTo(r)}, true)
	http.Redirect(w, r, dest.String(), http.StatusFound)
}

func (s *SSO) samlACS(w http.ResponseWriter, r *http.Request) {
	p, ok := s.saml[r.PathValue("name")]
	if !ok {
		http.NotFound(w, r)
		return
	}
	method := "saml:" + p.cfg.Name
	id, dest, err := p.acs(w, r)
	if err != nil {
		s.fail(w, r, method, id.Username, err)
		return
	}
	s.finish(w, r, method, id, dest, nil)
}

func (p *samlProvider) acs(w http.ResponseWriter, r *http.Request) (iam.ExternalIdentity, string, error) {
	var id iam.ExternalIdentity
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	if err := r.ParseForm(); err != nil {
		return id, "", err
	}
	st, err := p.s.takeState(w, r, "saml:"+p.cfg.Name)
	if err != nil {
		return id, "", err
	}
	if r.PostForm.Get("RelayState") != st.Nonce {
		return id, "", httpx.Public(errors.New("relay state mismatch"))
	}
	sp, err := p.provider(r.Context())
	if err != nil {
		return id, "", err
	}
	a, err := sp.ParseResponse(r, []string{st.State})
	if err != nil {
		var ie *saml.InvalidResponseError
		if errors.As(err, &ie) {
			err = fmt.Errorf("%w: %w", err, ie.PrivateErr)
		}
		return id, "", err
	}
	if a.Subject == nil || a.Subject.NameID == nil || a.Subject.NameID.Value == "" {
		return id, "", httpx.Public(errors.New("the assertion has no NameID"))
	}
	attr := func(name string) []string {
		var out []string
		for _, st := range a.AttributeStatements {
			for _, at := range st.Attributes {
				if at.Name == name || at.FriendlyName == name {
					for _, v := range at.Values {
						out = append(out, v.Value)
					}
				}
			}
		}
		return out
	}
	first := func(name string) string {
		if name == "" {
			return ""
		}
		if v := attr(name); len(v) > 0 {
			return v[0]
		}
		return ""
	}
	nameID := a.Subject.NameID.Value
	id = iam.ExternalIdentity{
		Source:      "saml:" + p.cfg.Name,
		ExternalID:  nameID,
		Username:    usernameFrom(first(p.cfg.UsernameAttribute), nameID),
		DisplayName: first(p.cfg.NameAttribute),
		Email:       first(p.cfg.EmailAttribute),
		Groups:      attr(p.cfg.GroupsAttribute),
		UserNameKey: nameID,
		SubjectIDs:  []string{nameID},
	}
	if p.cfg.SCIMUserNameAttribute != "" {
		id.UserNameKey = first(p.cfg.SCIMUserNameAttribute)
	}
	return id, st.ReturnTo, nil
}

// replayCache records consumed assertion ids in PostgreSQL, so an assertion is accepted once across the cluster.
type replayCache struct{ pool *pgxpool.Pool }

func (c replayCache) Consume(assertionID string, expiresAt time.Time) error {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	tag, err := c.pool.Exec(ctx, "INSERT INTO sso_replay (id, expires_at) VALUES ($1, $2) ON CONFLICT DO NOTHING",
		assertionID, expiresAt)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return saml.ErrAssertionReplayed
	}
	return nil
}
