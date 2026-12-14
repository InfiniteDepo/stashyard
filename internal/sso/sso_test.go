// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/xml"
	"errors"
	"io"
	"math/big"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/crewjam/saml"
	"github.com/go-jose/go-jose/v4"
	"github.com/go-jose/go-jose/v4/jwt"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/secret"
)

// fakeOIDC is a minimal OpenID Connect provider: discovery, JWKS, an authorization endpoint that signs the user
// in immediately, and a token endpoint that checks PKCE.
type fakeOIDC struct {
	*httptest.Server
	key    *rsa.PrivateKey
	claims map[string]any

	mu    sync.Mutex
	codes map[string]map[string]string // code -> authorize params
	// refresh maps the refresh tokens issued (with offline_access) to their subject; gone subjects are refused
	// with invalid_grant, and refreshDown answers refreshes with a server error.
	refresh     map[string]string
	gone        map[string]bool
	refreshDown bool
}

func newFakeOIDC(t *testing.T) *fakeOIDC {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	f := &fakeOIDC{key: key, codes: map[string]map[string]string{}, refresh: map[string]string{}, gone: map[string]bool{}}
	mux := http.NewServeMux()
	f.Server = httptest.NewTLSServer(mux)
	t.Cleanup(f.Close)
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"issuer": f.URL, "authorization_endpoint": f.URL + "/authorize", "token_endpoint": f.URL + "/token",
			"jwks_uri": f.URL + "/jwks", "id_token_signing_alg_values_supported": []string{"RS256"},
		})
	})
	mux.HandleFunc("/jwks", func(w http.ResponseWriter, _ *http.Request) {
		_ = json.NewEncoder(w).Encode(jose.JSONWebKeySet{Keys: []jose.JSONWebKey{{Key: &key.PublicKey, KeyID: "k1", Algorithm: "RS256", Use: "sig"}}})
	})
	mux.HandleFunc("/authorize", func(w http.ResponseWriter, r *http.Request) {
		q := r.URL.Query()
		code := randomString()
		f.mu.Lock()
		f.codes[code] = map[string]string{"nonce": q.Get("nonce"), "challenge": q.Get("code_challenge"),
			"redirect": q.Get("redirect_uri"), "client": q.Get("client_id"), "scope": q.Get("scope")}
		f.mu.Unlock()
		http.Redirect(w, r, q.Get("redirect_uri")+"?code="+code+"&state="+url.QueryEscape(q.Get("state")), http.StatusFound)
	})
	mux.HandleFunc("/token", func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set("Content-Type", "application/json")
		if r.PostForm.Get("grant_type") == "refresh_token" {
			f.mu.Lock()
			defer f.mu.Unlock()
			sub, ok := f.refresh[r.PostForm.Get("refresh_token")]
			switch {
			case f.refreshDown:
				w.WriteHeader(http.StatusServiceUnavailable)
				_, _ = io.WriteString(w, `{"error":"temporarily_unavailable"}`)
			case !ok || f.gone[sub]:
				w.WriteHeader(http.StatusBadRequest)
				_, _ = io.WriteString(w, `{"error":"invalid_grant","error_description":"user not found"}`)
			default: // rotate
				delete(f.refresh, r.PostForm.Get("refresh_token"))
				next := randomString()
				f.refresh[next] = sub
				_ = json.NewEncoder(w).Encode(map[string]any{"access_token": "at", "token_type": "Bearer", "refresh_token": next})
			}
			return
		}
		f.mu.Lock()
		req, ok := f.codes[r.PostForm.Get("code")]
		delete(f.codes, r.PostForm.Get("code"))
		f.mu.Unlock()
		sum := sha256.Sum256([]byte(r.PostForm.Get("code_verifier")))
		if !ok || base64.RawURLEncoding.EncodeToString(sum[:]) != req["challenge"] || r.PostForm.Get("redirect_uri") != req["redirect"] {
			w.WriteHeader(http.StatusBadRequest)
			_, _ = io.WriteString(w, `{"error":"invalid_grant"}`)
			return
		}
		claims := map[string]any{"nonce": req["nonce"], "aud": req["client"]}
		for k, v := range f.claims {
			claims[k] = v
		}
		out := map[string]any{"access_token": "at", "token_type": "Bearer", "id_token": f.sign(t, claims)}
		if slices.Contains(strings.Fields(req["scope"]), "offline_access") {
			rt := randomString()
			f.mu.Lock()
			f.refresh[rt] = claims["sub"].(string)
			f.mu.Unlock()
			out["refresh_token"] = rt
		}
		_ = json.NewEncoder(w).Encode(out)
	})
	return f
}

func (f *fakeOIDC) sign(t *testing.T, claims map[string]any) string {
	t.Helper()
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: jose.RS256, Key: f.key}, (&jose.SignerOptions{}).WithHeader("kid", "k1"))
	if err != nil {
		t.Fatal(err)
	}
	all := map[string]any{"iss": f.URL, "iat": time.Now().Unix(), "exp": time.Now().Add(time.Hour).Unix()}
	for k, v := range claims {
		all[k] = v
	}
	raw, err := jwt.Signed(signer).Claims(all).Serialize()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type harness struct {
	sso      *SSO
	srv      *httptest.Server
	store    *iam.Store
	client   *http.Client
	sessions []string
	audits   []string
	// auditErrors are the error details of failed logins.
	auditErrors []string
}

func newHarness(t *testing.T, idpClient *http.Client, oidcs []OIDCConfig, samls func(base string) []SAMLConfig,
	githubs ...GitHubConfig) *harness {
	t.Helper()
	box, err := secret.NewBox(base64.StdEncoding.EncodeToString([]byte(strings.Repeat("s", 32))))
	if err != nil {
		t.Fatal(err)
	}
	return newHarnessWith(t, idpClient, box, oidcs, samls, githubs...)
}

func newHarnessWith(t *testing.T, idpClient *http.Client, secrets Sealer, oidcs []OIDCConfig,
	samls func(base string) []SAMLConfig, githubs ...GitHubConfig) *harness {
	t.Helper()
	h := &harness{store: iam.NewStore(dbtest.New(t), nil)}
	mux := http.NewServeMux()
	h.srv = httptest.NewServer(mux)
	t.Cleanup(h.srv.Close)
	var sc []SAMLConfig
	if samls != nil {
		sc = samls(h.srv.URL)
	}
	var err error
	h.sso, err = New(Options{
		PublicURL: h.srv.URL, Key: []byte(strings.Repeat("k", 32)), Store: h.store, HTTPClient: idpClient, Secrets: secrets,
		StartSession: func(w http.ResponseWriter, _ *http.Request, u *iam.User, method string) error {
			h.sessions = append(h.sessions, u.Username+"/"+method)
			http.SetCookie(w, &http.Cookie{Name: "stashyard_session", Value: "s", Path: "/"})
			return nil
		},
		Audit: func(_ *http.Request, actor, action, _ string, success bool, details map[string]any) {
			h.audits = append(h.audits, actor+" "+action+" "+map[bool]string{true: "ok", false: "failed"}[success])
			if e, ok := details["error"].(string); ok {
				h.auditErrors = append(h.auditErrors, e)
			}
		},
	}, oidcs, sc, githubs)
	if err != nil {
		t.Fatal(err)
	}
	h.sso.Register(mux)
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) { _, _ = io.WriteString(w, "portal "+r.URL.Path) })
	jar, _ := cookiejar.New(nil)
	h.client = &http.Client{Jar: jar, Transport: idpClient.Transport, Timeout: 20 * time.Second}
	return h
}

func TestOIDCLogin(t *testing.T) {
	idp := newFakeOIDC(t)
	h := newHarness(t, idp.Client(), []OIDCConfig{{Name: "corp", Issuer: idp.URL, ClientID: "stashyard", ClientSecret: "s"}}, nil)
	ctx := context.Background()
	if _, err := h.store.CreateGroup(ctx, &iam.Group{Name: "devs", ExternalNames: []string{"idp-devs"}}); err != nil {
		t.Fatal(err)
	}
	idp.claims = map[string]any{"sub": "user-1", "preferred_username": "Dana", "email": "owner@example.com",
		"name": "Dana Example", "groups": []string{"idp-devs", "other"}}

	res, err := h.client.Get(h.srv.URL + "/api/v1/auth/oidc/corp/login?returnTo=/ui/repos")
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "portal /ui/repos" {
		t.Fatalf("login ended with %d %q", res.StatusCode, body)
	}
	if !slices.Equal(h.sessions, []string{"dana/oidc:corp"}) {
		t.Errorf("sessions = %v", h.sessions)
	}
	u, err := h.store.GetUser(ctx, "dana")
	if err != nil || u.Source != "oidc:corp" || u.DisplayName != "Dana Example" || !slices.Equal(u.Groups, []string{"devs"}) {
		t.Errorf("user %+v %v", u, err)
	}
	if len(h.sso.Providers()) != 1 || h.sso.Providers()[0].LoginURL != "/api/v1/auth/oidc/corp/login" {
		t.Errorf("providers = %+v", h.sso.Providers())
	}

	// A callback without the browser's state cookie (login CSRF), or with a forged state, is refused.
	bare := &http.Client{Transport: idp.Client().Transport, Timeout: 10 * time.Second}
	res, err = bare.Get(h.srv.URL + "/api/v1/auth/oidc/corp/callback?code=x&state=y")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized {
		t.Errorf("callback without state = %d", res.StatusCode)
	}

	// Disabled users cannot sign in through SSO.
	yes := true
	if _, err := h.store.UpdateUser(ctx, "dana", iam.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	res, err = h.client.Get(h.srv.URL + "/api/v1/auth/oidc/corp/login")
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || len(h.sessions) != 1 {
		t.Errorf("disabled login = %d, sessions %v", res.StatusCode, h.sessions)
	}
	if !slices.Contains(h.audits, "dana login failed") || !slices.Contains(h.audits, "dana login ok") {
		t.Errorf("audits = %v", h.audits)
	}
}

// TestOIDCBindsSCIMUsers: a user SCIM created is bound at their first OIDC sign-in by an externalId equal to the sub
// or oid claim; by name only when the provider sets scimUserNameClaim (a name claim can change and be reused).
func TestOIDCBindsSCIMUsers(t *testing.T) {
	idp := newFakeOIDC(t)
	h := newHarness(t, idp.Client(), []OIDCConfig{
		{Name: "corp", Issuer: idp.URL, ClientID: "stashyard", ClientSecret: "s"},
		{Name: "named", Issuer: idp.URL, ClientID: "stashyard", ClientSecret: "s", SCIMUserNameClaim: "upn"},
	}, nil)
	ctx := context.Background()
	corp := iam.SCIMScope{Provider: "corp", Source: "oidc:corp"}
	byOID, err := h.store.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "ada@example.com", ExternalID: "obj-7"})
	if err != nil {
		t.Fatal(err)
	}
	byName, err := h.store.SCIMCreateUser(ctx, corp, iam.SCIMUser{UserName: "bo@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	named, err := h.store.SCIMCreateUser(ctx, iam.SCIMScope{Provider: "named", Source: "oidc:named"},
		iam.SCIMUser{UserName: "cy@example.com"})
	if err != nil {
		t.Fatal(err)
	}
	login := func(provider string) int {
		t.Helper()
		res, err := h.client.Get(h.srv.URL + "/api/v1/auth/oidc/" + provider + "/login")
		if err != nil {
			t.Fatal(err)
		}
		_ = res.Body.Close()
		return res.StatusCode
	}
	subject := func(id int64) string {
		t.Helper()
		u, err := h.store.GetUserByID(ctx, id)
		if err != nil {
			t.Fatal(err)
		}
		return u.Subject
	}

	idp.claims = map[string]any{"sub": "pairwise-1", "oid": "obj-7", "preferred_username": "ada"}
	if st := login("corp"); st != http.StatusOK || subject(byOID.User.ID) != "pairwise-1" {
		t.Errorf("sign-in by oid: %d, subject %q", st, subject(byOID.User.ID))
	}
	// Without scimUserNameClaim, a name claim equal to the userName does not bind: the sign-in is refused, as the
	// username is taken, and the SCIM user stays unbound.
	idp.claims = map[string]any{"sub": "sub-2", "preferred_username": "bo@example.com", "upn": "bo@example.com"}
	if st := login("corp"); st == http.StatusOK || subject(byName.User.ID) != "" {
		t.Errorf("sign-in by name without scimUserNameClaim: %d, subject %q", st, subject(byName.User.ID))
	}
	// The refusal's audit entry (and log line) says why, for the admin: the user sees a generic message.
	if last := h.auditErrors[len(h.auditErrors)-1]; !strings.Contains(last, "provisioned") ||
		!strings.Contains(last, "objectId") || !strings.Contains(last, "scimUserNameClaim") {
		t.Errorf("audited error: %q", last)
	}
	idp.claims = map[string]any{"sub": "sub-3", "preferred_username": "someone", "upn": "CY@example.com"}
	if st := login("named"); st != http.StatusOK || subject(named.User.ID) != "sub-3" {
		t.Errorf("sign-in by scimUserNameClaim: %d, subject %q", st, subject(named.User.ID))
	}
}

func TestStateAndReturnTo(t *testing.T) {
	s := &SSO{opts: Options{Key: []byte(strings.Repeat("k", 32))}}
	raw := s.sign(loginState{Provider: "oidc:x", State: "abc", Expires: time.Now().Add(time.Minute).Unix()})
	if v, err := s.verify(raw); err != nil || v.State != "abc" {
		t.Errorf("verify: %v %+v", err, v)
	}
	// Change one character in the middle of the signature, always to a different one.
	dot := strings.LastIndexByte(raw, '.')
	i := dot + (len(raw)-dot)/2
	c := byte('A')
	if raw[i] == c {
		c = 'B'
	}
	tampered := raw[:i] + string(c) + raw[i+1:]
	if tampered == raw {
		t.Fatal("the tampered state equals the original")
	}
	if _, err := s.verify(tampered); err == nil {
		t.Error("tampered state accepted")
	}
	expired := s.sign(loginState{Expires: time.Now().Add(-time.Minute).Unix()})
	if _, err := s.verify(expired); err == nil {
		t.Error("expired state accepted")
	}
	for in, want := range map[string]string{"/ui": "/ui", "": "/", "//evil.example.org": "/", "https://evil.example.org": "/",
		"/\\evil.example.org": "/", "/ok?x=1": "/ok?x=1", "/\t/evil.example.org": "/", "/\n/evil.example.org": "/",
		"/%2F/evil.example.org": "/", "/x\\y": "/", "/a b": "/a%20b", "javascript:alert(1)": "/", "/\x7f/x": "/"} {
		r := httptest.NewRequest(http.MethodGet, "/?returnTo="+url.QueryEscape(in), nil)
		if got := returnTo(r); got != want {
			t.Errorf("returnTo(%q) = %q, want %q", in, got, want)
		}
	}
	if _, err := New(Options{}, []OIDCConfig{{Name: "x"}}, nil, nil); err == nil {
		t.Error("SSO without a key must fail")
	}
	if _, err := New(Options{Key: []byte(strings.Repeat("k", 32)), PublicURL: "https://registry.example.org"},
		[]OIDCConfig{{Name: "Bad Name", Issuer: "https://idp.example.org", ClientID: "c"}}, nil, nil); err == nil {
		t.Error("invalid provider name accepted")
	}
}

// fakeIdP is a SAML identity provider that signs in a fixed user.
type fakeIdP struct {
	*httptest.Server
	idp     *saml.IdentityProvider
	session *saml.Session
	spMeta  func() (*saml.EntityDescriptor, error)
}

func (f *fakeIdP) GetSession(http.ResponseWriter, *http.Request, *saml.IdpAuthnRequest) *saml.Session {
	return f.session
}

func (f *fakeIdP) GetServiceProvider(*http.Request, string) (*saml.EntityDescriptor, error) {
	return f.spMeta()
}

func selfSigned(t *testing.T) (*rsa.PrivateKey, *x509.Certificate) {
	t.Helper()
	key, _ := rsa.GenerateKey(rand.Reader, 2048)
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "idp.example.org"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour)}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, _ := x509.ParseCertificate(der)
	return key, cert
}

func newFakeIdP(t *testing.T) *fakeIdP {
	t.Helper()
	key, cert := selfSigned(t)
	f := &fakeIdP{}
	mux := http.NewServeMux()
	f.Server = httptest.NewServer(mux)
	t.Cleanup(f.Close)
	at := func(path string) url.URL { u, _ := url.Parse(f.URL + path); return *u }
	f.idp = &saml.IdentityProvider{Key: key, Signer: key, Certificate: cert,
		MetadataURL: at("/metadata"), SSOURL: at("/sso"),
		SessionProvider: f, ServiceProviderProvider: f}
	mux.Handle("/", f.idp.Handler())
	return f
}

var formField = regexp.MustCompile(`name="(SAMLResponse|RelayState)" value="([^"]*)"`)

func TestSAMLLogin(t *testing.T) {
	idp := newFakeIdP(t)
	h := newHarness(t, http.DefaultClient, nil, func(string) []SAMLConfig {
		return []SAMLConfig{{Name: "corp", IDPMetadataURL: idp.URL + "/metadata", UsernameAttribute: "uid",
			EmailAttribute: "mail", NameAttribute: "cn", GroupsAttribute: "eduPersonAffiliation"}}
	})
	idp.spMeta = func() (*saml.EntityDescriptor, error) {
		res, err := http.Get(h.srv.URL + "/api/v1/auth/saml/corp/metadata")
		if err != nil {
			return nil, err
		}
		defer func() { _ = res.Body.Close() }()
		var ed saml.EntityDescriptor
		err = xml.NewDecoder(res.Body).Decode(&ed)
		return &ed, err
	}
	ctx := context.Background()
	if _, err := h.store.CreateGroup(ctx, &iam.Group{Name: "staff", ExternalNames: []string{"staff"}}); err != nil {
		t.Fatal(err)
	}
	idp.session = &saml.Session{ID: "s1", NameID: "erin-id", UserName: "Erin", UserEmail: "owner@example.com",
		UserCommonName: "Erin Example", Groups: []string{"staff", "students"},
		CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)}

	acsPost := func() (*http.Response, url.Values) {
		res, err := h.client.Get(h.srv.URL + "/api/v1/auth/saml/corp/login?returnTo=/ui")
		if err != nil {
			t.Fatal(err)
		}
		page, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		form := url.Values{}
		for _, m := range formField.FindAllStringSubmatch(string(page), -1) {
			form.Set(m[1], htmlUnescape(m[2]))
		}
		if form.Get("SAMLResponse") == "" {
			t.Fatalf("identity provider page has no SAMLResponse (status %d): %.300s", res.StatusCode, page)
		}
		res, err = h.client.PostForm(h.srv.URL+"/api/v1/auth/saml/corp/acs", form)
		if err != nil {
			t.Fatal(err)
		}
		return res, form
	}
	res, form := acsPost()
	body, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if res.StatusCode != http.StatusOK || string(body) != "portal /ui" {
		t.Fatalf("acs ended with %d %q (audits %v)", res.StatusCode, body, h.audits)
	}
	u, err := h.store.GetUser(ctx, "erin")
	if err != nil || u.Source != "saml:corp" || u.Email != "owner@example.com" || u.DisplayName != "Erin Example" ||
		!slices.Equal(u.Groups, []string{"staff"}) {
		t.Errorf("user %+v %v", u, err)
	}

	// A captured response cannot be used again, even after starting a fresh login.
	if res, err := h.client.Get(h.srv.URL + "/api/v1/auth/saml/corp/login"); err != nil {
		t.Fatal(err)
	} else {
		_ = res.Body.Close()
	}
	res, err = h.client.PostForm(h.srv.URL+"/api/v1/auth/saml/corp/acs", form)
	if err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	if res.StatusCode != http.StatusUnauthorized || len(h.sessions) != 1 {
		t.Errorf("replayed response = %d, sessions %v", res.StatusCode, h.sessions)
	}

	// The service provider metadata names the ACS URL.
	res, err = http.Get(h.srv.URL + "/api/v1/auth/saml/corp/metadata")
	if err != nil {
		t.Fatal(err)
	}
	md, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	if !strings.Contains(string(md), h.srv.URL+"/api/v1/auth/saml/corp/acs") {
		t.Errorf("metadata: %.300s", md)
	}
}

func htmlUnescape(s string) string {
	return strings.NewReplacer("&#43;", "+", "&#61;", "=", "&amp;", "&", "&#34;", `"`, "&#39;", "'", "&lt;", "<", "&gt;", ">").Replace(s)
}

// TestSAMLBindsSCIMUserByExternalID: a user SCIM created with an externalId equal to the NameID is bound at their
// first SAML sign-in, though their userName matches neither the NameID nor any attribute.
func TestSAMLBindsSCIMUserByExternalID(t *testing.T) {
	idp := newFakeIdP(t)
	h := newHarness(t, http.DefaultClient, nil, func(string) []SAMLConfig {
		return []SAMLConfig{{Name: "corp", IDPMetadataURL: idp.URL + "/metadata", UsernameAttribute: "uid"}}
	})
	idp.spMeta = func() (*saml.EntityDescriptor, error) {
		res, err := http.Get(h.srv.URL + "/api/v1/auth/saml/corp/metadata")
		if err != nil {
			return nil, err
		}
		defer func() { _ = res.Body.Close() }()
		var ed saml.EntityDescriptor
		err = xml.NewDecoder(res.Body).Decode(&ed)
		return &ed, err
	}
	ctx := context.Background()
	prov, err := h.store.SCIMCreateUser(ctx, iam.SCIMScope{Provider: "corp", Source: "saml:corp"},
		iam.SCIMUser{UserName: "frank.x@example.com", ExternalID: "frank-id"})
	if err != nil {
		t.Fatal(err)
	}
	idp.session = &saml.Session{ID: "s1", NameID: "frank-id", UserName: "frank",
		CreateTime: time.Now(), ExpireTime: time.Now().Add(time.Hour)}
	res, err := h.client.Get(h.srv.URL + "/api/v1/auth/saml/corp/login")
	if err != nil {
		t.Fatal(err)
	}
	page, _ := io.ReadAll(res.Body)
	_ = res.Body.Close()
	form := url.Values{}
	for _, m := range formField.FindAllStringSubmatch(string(page), -1) {
		form.Set(m[1], htmlUnescape(m[2]))
	}
	if res, err = h.client.PostForm(h.srv.URL+"/api/v1/auth/saml/corp/acs", form); err != nil {
		t.Fatal(err)
	}
	_ = res.Body.Close()
	u, err := h.store.GetUserByID(ctx, prov.User.ID)
	if res.StatusCode != http.StatusOK || err != nil || u.Subject != "frank-id" {
		t.Errorf("sign-in: %d, provisioned user %+v %v", res.StatusCode, u, err)
	}
}

func TestReplayCache(t *testing.T) {
	c := replayCache{pool: dbtest.New(t)}
	if err := c.Consume("a1", time.Now().Add(time.Minute)); err != nil {
		t.Fatal(err)
	}
	if err := c.Consume("a1", time.Now().Add(time.Minute)); !errors.Is(err, saml.ErrAssertionReplayed) {
		t.Errorf("second consume: %v", err)
	}
}

func TestCIExchange(t *testing.T) {
	idp := newFakeOIDC(t)
	store := iam.NewStore(dbtest.New(t), nil)
	ctx := context.Background()
	if _, err := store.CreateGroup(ctx, &iam.Group{Name: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.CreateUser(ctx, iam.NewUser{Username: "gha", Kind: iam.KindService, OwnerGroup: "ci"}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.PutTrustRule(ctx, &iam.TrustRule{Name: "main", Issuer: idp.URL, Audience: "stashyard",
		Claims: map[string]string{"repository": "example-org/example-repo", "ref": "refs/heads/main"}, ServiceAccount: "gha",
		Repositories: []string{"libs"}, TokenLifetime: iam.Duration(30 * time.Minute)}); err != nil {
		t.Fatal(err)
	}
	ex := NewCIExchange(store, idp.Client())
	good := map[string]any{"sub": "repo:example-org/example-repo:ref:refs/heads/main", "aud": "stashyard",
		"repository": "example-org/example-repo", "ref": "refs/heads/main"}
	res, err := ex.Exchange(ctx, idp.sign(t, good))
	if err != nil {
		t.Fatal(err)
	}
	if res.Token.Owner != "gha" || res.Token.Origin != "ci" || !slices.Equal(res.Token.Repositories, []string{"libs"}) ||
		time.Until(*res.Token.ExpiresAt) > 31*time.Minute {
		t.Errorf("issued %+v", res.Token)
	}
	if _, owner, err := store.ResolveToken(ctx, res.Secret); err != nil || owner.Username != "gha" {
		t.Errorf("issued key does not work: %v", err)
	}

	with := func(k string, v any) map[string]any {
		c := map[string]any{}
		for kk, vv := range good {
			c[kk] = vv
		}
		c[k] = v
		return c
	}
	for name, raw := range map[string]string{
		"other branch":   idp.sign(t, with("ref", "refs/heads/feature")),
		"other audience": idp.sign(t, with("aud", "someone-else")),
		"expired":        idp.sign(t, with("exp", time.Now().Add(-time.Hour).Unix())),
		"unknown issuer": idp.sign(t, with("iss", "https://ci.example.org")),
		"not a jwt":      "nope",
	} {
		if _, err := ex.Exchange(ctx, raw); !errors.Is(err, ErrUntrusted) {
			t.Errorf("%s: %v, want untrusted", name, err)
		}
	}
	// A token signed by another key is rejected.
	other := newFakeOIDC(t)
	forged := other.sign(t, with("iss", idp.URL))
	if _, err := ex.Exchange(ctx, forged); !errors.Is(err, ErrUntrusted) {
		t.Errorf("forged: %v", err)
	}
	yes := true
	if _, err := store.UpdateUser(ctx, "gha", iam.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if _, err := ex.Exchange(ctx, idp.sign(t, good)); !errors.Is(err, ErrUntrusted) {
		t.Errorf("disabled service account: %v", err)
	}
}
