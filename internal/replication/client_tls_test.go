// SPDX-License-Identifier: Apache-2.0

package replication

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

// testCert makes a certificate for the names, signed by parent (self-signed when nil).
func testCert(t *testing.T, cn string, ca bool, parent *x509.Certificate, parentKey *ecdsa.PrivateKey, dns []string,
	ips []net.IP) (*x509.Certificate, *ecdsa.PrivateKey, string) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour), DNSNames: dns, IPAddresses: ips,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, BasicConstraintsValid: true, IsCA: ca,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if parent == nil {
		parent, parentKey = tmpl, key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, parent, &key.PublicKey, parentKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return c, key, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

// tlsHome serves 200 over TLS with the certificate.
func tlsHome(t *testing.T, c *x509.Certificate, key *ecdsa.PrivateKey) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{c.Raw}, PrivateKey: key}}}
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return srv.URL
}

func pinOf(c *x509.Certificate) string {
	s := sha256.Sum256(c.Raw)
	return hex.EncodeToString(s[:])
}

// TestClientTLS: the home's certificate is always verified, its chain and its host name, against the configured CA
// certificate or else the system's roots; a pin is checked in addition.
func TestClientTLS(t *testing.T) {
	local := []net.IP{net.ParseIP("127.0.0.1")}
	self, selfKey, selfPEM := testCert(t, "home", false, nil, nil, nil, local)
	wrongName, wrongKey, wrongPEM := testCert(t, "home", false, nil, nil, []string{"replica.example.org"}, nil)
	ca, caKey, caPEM := testCert(t, "Example CA", true, nil, nil, nil, nil)
	leaf, leafKey, _ := testCert(t, "home", false, ca, caKey, nil, local)
	other, _, _ := testCert(t, "other", false, nil, nil, nil, local)

	for _, c := range []struct {
		name         string
		cert         *x509.Certificate
		key          *ecdsa.PrivateKey
		caCert, pin  string
		ok           bool
		wantInErrors string
	}{
		{"self-signed with a SAN", self, selfKey, selfPEM, "", true, ""},
		{"self-signed, pinned", self, selfKey, selfPEM, pinOf(self), true, ""},
		{"wrong pin", self, selfKey, selfPEM, pinOf(other), false, "not the one pinned"},
		{"wrong host name", wrongName, wrongKey, wrongPEM, "", false, "127.0.0.1"},
		{"wrong host name, pinned", wrongName, wrongKey, wrongPEM, pinOf(wrongName), false, "127.0.0.1"},
		{"CA-signed", leaf, leafKey, caPEM, "", true, ""},
		{"CA-signed, pinned", leaf, leafKey, caPEM, pinOf(leaf), true, ""},
		{"CA-signed, pinned to the CA", leaf, leafKey, caPEM, pinOf(ca), false, "not the one pinned"},
		{"system roots", self, selfKey, "", "", false, "certificate"},
		{"system roots, pinned", self, selfKey, "", pinOf(self), false, "certificate"},
	} {
		t.Run(c.name, func(t *testing.T) {
			u := tlsHome(t, c.cert, c.key)
			cl, err := newClient(peerConn{Name: "hq", URL: u, CACert: c.caCert, Pin: c.pin}, nil, nil, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer cl.close()
			res, err := cl.http.Get(u)
			if res != nil {
				_ = res.Body.Close()
			}
			if c.ok && err != nil {
				t.Fatalf("GET: %v", err)
			}
			if !c.ok && (err == nil || !strings.Contains(err.Error(), c.wantInErrors)) {
				t.Fatalf("GET = %v, want an error with %q", err, c.wantInErrors)
			}
		})
	}
	if _, err := newClient(peerConn{Pin: "abcd"}, nil, nil, 0); err == nil {
		t.Error("a short pin is accepted")
	}
	if _, err := newClient(peerConn{CACert: "not PEM"}, nil, nil, 0); err == nil {
		t.Error("a CA certificate that is not PEM is accepted")
	}
}

// TestPeerConnectionValidation: pins and CA certificates are checked when a peer is saved.
func TestPeerConnectionValidation(t *testing.T) {
	_, _, good := testCert(t, "home", false, nil, nil, []string{"registry.example.org"}, nil)
	s := &Service{opts: Options{}}
	for name, in := range map[string]PeerInput{
		"short pin":     {URL: "https://registry.example.org", CertSHA256: "abcd"},
		"non-hex pin":   {URL: "https://registry.example.org", CertSHA256: strings.Repeat("z", 64)},
		"not PEM":       {URL: "https://registry.example.org", CACert: "hello"},
		"a key":         {URL: "https://registry.example.org", CACert: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----\n"},
		"trailing junk": {URL: "https://registry.example.org", CACert: good + "junk"},
		"no url":        {CACert: good},
	} {
		if _, err := s.connection(&in); err == nil || !strings.Contains(err.Error(), httpx.ErrBadRequest.Error()) {
			t.Errorf("%s: %v", name, err)
		}
	}
	in := PeerInput{URL: "https://registry.example.org", CACert: good, CertSHA256: strings.ToUpper(strings.Repeat("ab:", 31) + "ab")}
	pc, err := s.connection(&in)
	if err != nil || pc.caCert == nil || *pc.cert != strings.Repeat("ab", 32) {
		t.Errorf("valid: %+v, %v", pc, err)
	}
}
