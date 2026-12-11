// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"bytes"
	"encoding/base64"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// awsKeyRE takes the access key ID out of a SigV4 Authorization header.
var awsKeyRE = regexp.MustCompile(`Credential=([A-Z0-9]+)/`)

// fakeAWS answers STS AssumeRole and ECR GetAuthorizationToken (the protocols the AWS SDK speaks), recording which
// access key signed each call.
type fakeAWS struct {
	srv      *httptest.Server
	mu       sync.Mutex
	calls    []string // "sts:<key>:<role>:<external id>", "ecr:<key>"
	expiries time.Duration
	password string
}

func newFakeAWS(t *testing.T, password string) *fakeAWS {
	f := &fakeAWS{password: password, expiries: 12 * time.Hour}
	f.srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		key := ""
		if m := awsKeyRE.FindStringSubmatch(r.Header.Get("Authorization")); m != nil {
			key = m[1]
		}
		f.mu.Lock()
		defer f.mu.Unlock()
		switch {
		case r.Header.Get("X-Amz-Target") == "AmazonEC2ContainerRegistry_V20150921.GetAuthorizationToken":
			f.calls = append(f.calls, "ecr:"+key)
			if key == "AKIABAD" {
				w.Header().Set("Content-Type", "application/x-amz-json-1.1")
				w.WriteHeader(http.StatusBadRequest)
				_, _ = fmt.Fprint(w, `{"__type":"UnrecognizedClientException","message":"bad key"}`)
				return
			}
			tok := base64.StdEncoding.EncodeToString([]byte("AWS:" + f.password))
			w.Header().Set("Content-Type", "application/x-amz-json-1.1")
			_, _ = fmt.Fprintf(w, `{"authorizationData":[{"authorizationToken":%q,"expiresAt":%d,"proxyEndpoint":"https://x"}]}`,
				tok, time.Now().Add(f.expiries).Unix())
		case r.Form.Get("Action") == "AssumeRole":
			f.calls = append(f.calls, "sts:"+key+":"+r.Form.Get("RoleArn")+":"+r.Form.Get("ExternalId"))
			w.Header().Set("Content-Type", "text/xml")
			_, _ = fmt.Fprint(w, `<AssumeRoleResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><AssumeRoleResult>`+
				`<Credentials><AccessKeyId>ASIAROLE</AccessKeyId><SecretAccessKey>s</SecretAccessKey><SessionToken>t</SessionToken>`+
				`<Expiration>2099-01-01T00:00:00Z</Expiration></Credentials><AssumedRoleUser><Arn>arn:aws:sts::123456789012:assumed-role/pull/stashyard</Arn>`+
				`<AssumedRoleId>AROA:stashyard</AssumedRoleId></AssumedRoleUser></AssumeRoleResult><ResponseMetadata><RequestId>1</RequestId></ResponseMetadata></AssumeRoleResponse>`)
		default:
			http.Error(w, "unexpected AWS call", http.StatusBadRequest)
		}
	}))
	t.Cleanup(f.srv.Close)
	return f
}

func (f *fakeAWS) setExpiry(d time.Duration) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.expiries = d
}

func (f *fakeAWS) take() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	c := f.calls
	f.calls = nil
	return c
}

// isolateAWS points the AWS SDK at fake endpoints and away from the host's own configuration and credentials.
func isolateAWS(t *testing.T, endpoint string) {
	none := filepath.Join(t.TempDir(), "none")
	for k, v := range map[string]string{"AWS_ENDPOINT_URL_ECR": endpoint, "AWS_ENDPOINT_URL_STS": endpoint,
		"AWS_CONFIG_FILE": none, "AWS_SHARED_CREDENTIALS_FILE": none, "AWS_EC2_METADATA_DISABLED": "true",
		"AWS_ACCESS_KEY_ID": "", "AWS_SECRET_ACCESS_KEY": "", "AWS_SESSION_TOKEN": "", "AWS_PROFILE": "",
		"AWS_REGION": "", "AWS_DEFAULT_REGION": "", "AWS_ROLE_ARN": "", "AWS_WEB_IDENTITY_TOKEN_FILE": ""} {
		t.Setenv(k, v)
	}
}

// basicRegistry fronts a node's repository as an upstream registry that wants HTTP basic credentials (as ECR
// does), counting the requests it lets through.
func basicRegistry(t *testing.T, node, user, password string, hits *atomic.Int32) *httptest.Server {
	target, _ := url.Parse(node)
	proxy := httputil.NewSingleHostReverseProxy(target)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if u, p, ok := r.BasicAuth(); !ok || u != user || p != password {
			w.Header().Set("WWW-Authenticate", `Basic realm="ecr"`)
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		hits.Add(1)
		r.Header.Del("Authorization")
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDockerECRRemote(t *testing.T) {
	aws := newFakeAWS(t, "ecr-password")
	isolateAWS(t, aws.srv.URL)
	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"src","format":"docker","kind":"local","anonymousRead":true}`)
	config := []byte(`{"os":"linux"}`)
	layer := []byte("an ECR layer")
	cfg, l := pushBlob(t, a, "src/team/app", config, admin), pushBlob(t, a, "src/team/app", layer, admin)
	man := imageManifest(cfg, len(config), map[string]int{l: len(layer)}, nil)
	for _, tag := range []string{"1", "2", "3"} {
		mustDo(t, 201, "PUT", a+"/v2/src/team/app/manifests/"+tag, string(man), with(admin, "Content-Type", ociManifest))
	}
	var hits atomic.Int32
	reg := basicRegistry(t, a, "AWS", "ecr-password", &hits)

	// Static keys, then a role assumed with STS: ECR is asked with the role's credentials, once while the token
	// lasts.
	createRepo(t, a, `{"name":"ecr-role","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"username":"AKIASTATIC","password":"static-secret","cloudAuth":{"type":"ecr","region":"eu-west-1",
		"roleARN":"arn:aws:iam::123456789012:role/pull","externalID":"ext-1"}}}`)
	if r := mustDo(t, 200, "GET", a+"/v2/ecr-role/src/team/app/manifests/1", "", nil); !bytes.Equal(r.body, man) {
		t.Fatal("manifest through ECR differs")
	}
	if r := mustDo(t, 200, "GET", a+"/v2/ecr-role/src/team/app/blobs/"+l, "", nil); !bytes.Equal(r.body, layer) {
		t.Fatal("layer through ECR differs")
	}
	mustDo(t, 200, "GET", a+"/v2/ecr-role/src/team/app/manifests/2", "", nil)
	if got := strings.Join(aws.take(), " "); got != "sts:AKIASTATIC:arn:aws:iam::123456789012:role/pull:ext-1 ecr:ASIAROLE" {
		t.Errorf("AWS calls = %s", got)
	}
	if hits.Load() < 3 {
		t.Errorf("registry hits = %d", hits.Load())
	}

	// A token close to expiry is renewed before it is used again.
	aws.setExpiry(20 * time.Minute)
	createRepo(t, a, `{"name":"ecr-short","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"username":"AKIASHORT","password":"s","cloudAuth":{"type":"ecr","region":"eu-west-1"}}}`)
	mustDo(t, 200, "GET", a+"/v2/ecr-short/src/team/app/manifests/1", "", nil)
	mustDo(t, 200, "GET", a+"/v2/ecr-short/src/team/app/manifests/3", "", nil)
	if got := strings.Join(aws.take(), " "); got != "ecr:AKIASHORT ecr:AKIASHORT" {
		t.Errorf("AWS calls with short-lived tokens = %s", got)
	}
	aws.setExpiry(12 * time.Hour)

	// No keys: the AWS default chain (here the environment), with a custom CA bundle configured.
	tlsSrv := httptest.NewTLSServer(http.NotFoundHandler())
	bundle := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bundle, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: tlsSrv.Certificate().Raw}), 0o600); err != nil {
		t.Fatal(err)
	}
	tlsSrv.Close()
	t.Setenv("AWS_CA_BUNDLE", bundle)
	t.Setenv("AWS_ACCESS_KEY_ID", "AKIAENV")
	t.Setenv("AWS_SECRET_ACCESS_KEY", "env-secret")
	createRepo(t, a, `{"name":"ecr-env","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"cloudAuth":{"type":"ecr","region":"eu-west-1"}}}`)
	mustDo(t, 200, "GET", a+"/v2/ecr-env/src/team/app/manifests/1", "", nil)
	if got := strings.Join(aws.take(), " "); got != "ecr:AKIAENV" {
		t.Errorf("AWS calls with the default chain = %s", got)
	}

	// Rejected keys fail the pull, and invalid configurations are refused.
	createRepo(t, a, `{"name":"ecr-bad","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"username":"AKIABAD","password":"s","cloudAuth":{"type":"ecr","region":"eu-west-1"}}}`)
	// Concurrent pulls share one failed request, and the failure is remembered for a while.
	var wg sync.WaitGroup
	for range 5 {
		wg.Go(func() {
			if r := do(t, "GET", a+"/v2/ecr-bad/src/team/app/manifests/1", nil, nil); r.code == 200 {
				t.Errorf("pull with rejected keys = %d", r.code)
			}
		})
	}
	wg.Wait()
	if r := do(t, "GET", a+"/v2/ecr-bad/src/team/app/manifests/2", nil, nil); r.code == 200 {
		t.Errorf("pull with rejected keys = %d", r.code)
	}
	if got := strings.Join(aws.take(), " "); got != "ecr:AKIABAD" {
		t.Errorf("AWS calls with rejected keys = %s", got)
	}
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"x","format":"docker","kind":"remote","remote":{"url":"http://registry.example.org","cloudAuth":{"type":"ecr"}}}`, admin)
	for _, bad := range []string{`{"type":"gcr"}`, `{"type":"acr","region":"x"}`, `{"type":"ecr","roleARN":"pull"}`,
		`{"type":"ecr","externalID":"x"}`, `{"type":"ecr","tenantID":"t"}`} {
		mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"x","format":"docker","kind":"remote","remote":{"url":"https://registry.example.org","cloudAuth":`+bad+`}}`, admin)
	}
	mustDo(t, 400, "POST", a+"/api/v1/repositories", `{"name":"x","format":"npm","kind":"remote","remote":{"url":"https://registry.example.org","cloudAuth":{"type":"ecr"}}}`, admin)
}

// fakeACR is an Azure Container Registry with its token exchange (/oauth2/exchange: an Entra ID access token for a
// refresh token) and token service (/oauth2/token: the refresh token, as a password, for an access token), in
// front of a node's repository.
func fakeACR(t *testing.T, node, aadToken string, exchanges *atomic.Int32) *httptest.Server {
	target, _ := url.Parse(node)
	proxy := httputil.NewSingleHostReverseProxy(target)
	// A refresh token shaped like ACR's (a JWT) with an expiry three hours out.
	claims := base64.RawURLEncoding.EncodeToString([]byte(fmt.Sprintf(`{"exp":%d}`, time.Now().Add(3*time.Hour).Unix())))
	refresh := "eyJhbGciOiJub25lIn0." + claims + ".sig"
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		host := strings.TrimPrefix(srv.URL, "http://")
		switch r.URL.Path {
		case "/oauth2/exchange":
			_ = r.ParseForm()
			if r.Form.Get("grant_type") != "access_token" || r.Form.Get("access_token") != aadToken || r.Form.Get("service") != host {
				http.Error(w, "bad exchange "+r.Form.Encode(), http.StatusUnauthorized)
				return
			}
			exchanges.Add(1)
			_, _ = fmt.Fprintf(w, `{"refresh_token":%q}`, refresh)
		case "/oauth2/token":
			if u, p, _ := r.BasicAuth(); u != "00000000-0000-0000-0000-000000000000" || p != refresh {
				http.Error(w, "bad refresh token", http.StatusUnauthorized)
				return
			}
			_, _ = fmt.Fprint(w, `{"access_token":"acr-access"}`)
		default:
			if r.Header.Get("Authorization") != "Bearer acr-access" {
				w.Header().Set("WWW-Authenticate", fmt.Sprintf(`Bearer realm="%s/oauth2/token",service="%s",scope="repository:src/team/app:pull"`, srv.URL, host))
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			r.Header.Del("Authorization")
			proxy.ServeHTTP(w, r)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestDockerACRRemote(t *testing.T) {
	const tenant = "11111111-2222-3333-4444-555555555555"
	var entra []string
	var mu sync.Mutex
	aad := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		if r.URL.Path != "/"+tenant+"/oauth2/v2.0/token" || r.Form.Get("scope") != "https://containerregistry.azure.net/.default" {
			http.Error(w, "bad request "+r.URL.Path, http.StatusBadRequest)
			return
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.Form.Get("client_id") == "sp-client" && r.Form.Get("client_secret") == "sp-secret":
			entra = append(entra, "secret")
		case r.Form.Get("client_id") == "wi-client" && r.Form.Get("client_assertion") == "federated-jwt" &&
			r.Form.Get("client_assertion_type") == "urn:ietf:params:oauth:client-assertion-type:jwt-bearer":
			entra = append(entra, "workload")
		default:
			http.Error(w, `{"error":"invalid_client"}`, http.StatusUnauthorized)
			return
		}
		_, _ = fmt.Fprint(w, `{"access_token":"aad-token","token_type":"Bearer","expires_in":3600}`)
	}))
	defer aad.Close()
	t.Setenv("AZURE_AUTHORITY_HOST", aad.URL)
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", "")
	t.Setenv("AZURE_CLIENT_ID", "")
	t.Setenv("AZURE_TENANT_ID", "")

	a := cluster(t, 1)[0].url
	createRepo(t, a, `{"name":"src","format":"docker","kind":"local","anonymousRead":true}`)
	config := []byte(`{"os":"linux"}`)
	layer := []byte("an ACR layer")
	cfg, l := pushBlob(t, a, "src/team/app", config, admin), pushBlob(t, a, "src/team/app", layer, admin)
	man := imageManifest(cfg, len(config), map[string]int{l: len(layer)}, nil)
	mustDo(t, 201, "PUT", a+"/v2/src/team/app/manifests/1", string(man), with(admin, "Content-Type", ociManifest))
	mustDo(t, 201, "PUT", a+"/v2/src/team/app/manifests/2", string(man), with(admin, "Content-Type", ociManifest))
	var exchanges atomic.Int32
	reg := fakeACR(t, a, "aad-token", &exchanges)

	// A service principal: one Entra ID token and one exchange while the refresh token lasts.
	createRepo(t, a, `{"name":"acr-sp","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"username":"sp-client","password":"sp-secret","cloudAuth":{"type":"acr","tenantID":"`+tenant+`"}}}`)
	if r := mustDo(t, 200, "GET", a+"/v2/acr-sp/src/team/app/manifests/1", "", nil); !bytes.Equal(r.body, man) {
		t.Fatal("manifest through ACR differs")
	}
	if r := mustDo(t, 200, "GET", a+"/v2/acr-sp/src/team/app/blobs/"+l, "", nil); !bytes.Equal(r.body, layer) {
		t.Fatal("layer through ACR differs")
	}
	mustDo(t, 200, "GET", a+"/v2/acr-sp/src/team/app/manifests/2", "", nil)
	if strings.Join(entra, " ") != "secret" || exchanges.Load() != 1 {
		t.Errorf("Entra ID calls = %v, exchanges = %d", entra, exchanges.Load())
	}

	// Workload identity: the projected service account token, the client and the tenant from the environment.
	tokenFile := filepath.Join(t.TempDir(), "token")
	if err := os.WriteFile(tokenFile, []byte("federated-jwt\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Setenv("AZURE_FEDERATED_TOKEN_FILE", tokenFile)
	t.Setenv("AZURE_CLIENT_ID", "wi-client")
	t.Setenv("AZURE_TENANT_ID", tenant)
	createRepo(t, a, `{"name":"acr-wi","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"cloudAuth":{"type":"acr"}}}`)
	mustDo(t, 200, "GET", a+"/v2/acr-wi/src/team/app/manifests/1", "", nil)
	if strings.Join(entra, " ") != "secret workload" || exchanges.Load() != 2 {
		t.Errorf("Entra ID calls = %v, exchanges = %d", entra, exchanges.Load())
	}

	// A rejected secret fails the pull.
	createRepo(t, a, `{"name":"acr-bad","format":"docker","kind":"remote","anonymousRead":true,"remote":{"url":"`+reg.URL+`",
		"username":"sp-client","password":"wrong","cloudAuth":{"type":"acr","tenantID":"`+tenant+`"}}}`)
	if r := do(t, "GET", a+"/v2/acr-bad/src/team/app/manifests/1", nil, nil); r.code == 200 {
		t.Errorf("pull with a rejected secret = %d", r.code)
	}
}
