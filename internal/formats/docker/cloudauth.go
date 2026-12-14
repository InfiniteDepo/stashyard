// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/aws/aws-sdk-go-v2/aws"
	awsconfig "github.com/aws/aws-sdk-go-v2/config"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/credentials/stscreds"
	"github.com/aws/aws-sdk-go-v2/service/ecr"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"golang.org/x/sync/singleflight"

	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// credRefresh is how long before they expire cloud registry credentials are renewed (ECR's last 12 hours,
	// ACR's refresh tokens 3 hours).
	credRefresh = 30 * time.Minute
	// credFailure is how long a failure to get credentials is remembered before the cloud is asked again.
	credFailure = 30 * time.Second
	// acrUsername is the user name ACR expects with a refresh token.
	acrUsername = "00000000-0000-0000-0000-000000000000"
	// acrScope is the Entra ID scope of ACR's data plane.
	acrScope = "https://containerregistry.azure.net/.default"
	// defaultAuthority is Entra ID's public-cloud authority; AZURE_AUTHORITY_HOST overrides it (sovereign clouds).
	defaultAuthority = "https://login.microsoftonline.com/"
)

// ecrHostRE matches an ECR registry host name (IPv4 or dual-stack endpoint) and captures its region.
var ecrHostRE = regexp.MustCompile(`^[0-9]{12}\.dkr[.-]ecr(?:-fips)?\.([a-z0-9-]+)\.(?:amazonaws\.com(?:\.cn)?|on\.aws)$`)

// cloudCreds caches registry credentials obtained from cloud identities, per repository and configuration.
type cloudCreds struct {
	mu    sync.Mutex
	creds map[string]cloudCred
	// fetch shares one request to the cloud between concurrent pulls, its failure included.
	fetch singleflight.Group
}

type cloudCred struct {
	username, password string
	expires            time.Time
	// err is a recent failure, kept until expires so a broken identity is not asked again on every pull.
	err error
}

func newCloudCreds() *cloudCreds { return &cloudCreds{creds: map[string]cloudCred{}} }

// registryCreds returns the username and password a docker remote sends its upstream: the configured ones, or for
// cloudAuth, credentials obtained from the cloud identity and renewed before they expire.
func (h *handler) registryCreds(ctx context.Context, rp *repo.Repository, host, scheme, username, password string) (string, string, error) {
	ca := rp.Remote.CloudAuth
	if ca == nil {
		return username, password, nil
	}
	key := strings.Join([]string{rp.Name, rp.Remote.URL, ca.Type, ca.Region, ca.RoleARN, ca.ExternalID, ca.TenantID,
		username, rp.Remote.SealedPassword()}, "\x00")
	c := h.cloud
	cached := func() (cloudCred, bool) {
		c.mu.Lock()
		defer c.mu.Unlock()
		cr, ok := c.creds[key]
		if cr.err != nil {
			return cr, ok && time.Now().Before(cr.expires)
		}
		return cr, ok && time.Until(cr.expires) > credRefresh
	}
	if cr, ok := cached(); ok {
		return cr.username, cr.password, cr.err
	}
	ch := c.fetch.DoChan(key, func() (any, error) {
		if cr, ok := cached(); ok {
			return cr, nil
		}
		// Not tied to one pull: the result is shared with the others waiting, and cached.
		fctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), time.Minute)
		defer cancel()
		var cr cloudCred
		var err error
		switch ca.Type {
		case repo.CloudECR:
			cr, err = ecrCreds(fctx, ca, host, username, password)
		case repo.CloudACR:
			cr, err = acrCreds(fctx, h.svc.Fetcher.HTTPClient(), ca, host, scheme, username, password)
		default:
			err = fmt.Errorf("unknown cloudAuth type %q", ca.Type)
		}
		if err != nil {
			// The cause is logged here only: it may derive from the configured secret, so the error that requests
			// carry is fixed text.
			cr = cloudCred{err: fmt.Errorf("%w: cannot obtain %s credentials for %s (see the server log)", remote.ErrAuth, ca.Type, rp.Name),
				expires: time.Now().Add(credFailure)}
			h.svc.Log.Warn("registry credentials failed", "repo", rp.Name, "type", ca.Type, "err", err)
		} else {
			h.svc.Log.Info("registry credentials obtained", "repo", rp.Name, "type", ca.Type, "expires", cr.expires)
		}
		c.mu.Lock()
		if len(c.creds) > 1000 {
			c.creds = map[string]cloudCred{}
		}
		c.creds[key] = cr
		c.mu.Unlock()
		return cr, nil
	})
	select {
	case res := <-ch:
		cr := res.Val.(cloudCred)
		return cr.username, cr.password, cr.err
	case <-ctx.Done():
		return "", "", ctx.Err()
	}
}

// ecrCreds asks ECR for an authorization token, with an access key or the AWS default chain (environment, IRSA,
// EKS Pod Identity, instance role), after assuming a role if one is configured. AWS_ENDPOINT_URL_ECR and
// AWS_ENDPOINT_URL_STS point the clients elsewhere (VPC endpoints).
// The SDK uses its own HTTP client, which honours AWS_CA_BUNDLE and the proxy environment.
func ecrCreds(ctx context.Context, ca *repo.CloudAuth, host, keyID, secret string) (cloudCred, error) {
	region := ca.Region
	if region == "" {
		region = ecrRegion(host)
	}
	var opts []func(*awsconfig.LoadOptions) error
	if region != "" {
		opts = append(opts, awsconfig.WithRegion(region))
	}
	if keyID != "" {
		opts = append(opts, awsconfig.WithCredentialsProvider(credentials.NewStaticCredentialsProvider(keyID, secret, "")))
	}
	cfg, err := awsconfig.LoadDefaultConfig(ctx, opts...)
	if err != nil {
		return cloudCred{}, err
	}
	if cfg.Region == "" {
		return cloudCred{}, errors.New("no AWS region: set cloudAuth.region")
	}
	if ca.RoleARN != "" {
		cfg.Credentials = aws.NewCredentialsCache(stscreds.NewAssumeRoleProvider(sts.NewFromConfig(cfg), ca.RoleARN,
			func(o *stscreds.AssumeRoleOptions) {
				o.RoleSessionName = "stashyard"
				if ca.ExternalID != "" {
					o.ExternalID = aws.String(ca.ExternalID)
				}
			}))
	}
	out, err := ecr.NewFromConfig(cfg).GetAuthorizationToken(ctx, &ecr.GetAuthorizationTokenInput{})
	if err != nil {
		return cloudCred{}, err
	}
	if len(out.AuthorizationData) == 0 || out.AuthorizationData[0].AuthorizationToken == nil {
		return cloudCred{}, errors.New("ECR returned no authorization token")
	}
	d := out.AuthorizationData[0]
	raw, err := base64.StdEncoding.DecodeString(*d.AuthorizationToken)
	user, pass, ok := strings.Cut(string(raw), ":")
	if err != nil || !ok {
		return cloudCred{}, errors.New("ECR returned a malformed authorization token")
	}
	expires := time.Now().Add(12 * time.Hour)
	if d.ExpiresAt != nil {
		expires = *d.ExpiresAt
	}
	return cloudCred{username: user, password: pass, expires: expires}, nil
}

// ecrRegion is the region of an ECR registry host ("host" or "host:port"), or "" for another host.
func ecrRegion(host string) string {
	if m := ecrHostRE.FindStringSubmatch((&url.URL{Host: host}).Hostname()); m != nil {
		return m[1]
	}
	return ""
}

// acrCreds gets an Entra ID access token for ACR (a service principal's secret, workload identity from
// AZURE_FEDERATED_TOKEN_FILE, or else managed identity) and exchanges it for an ACR refresh token, which the
// registry's token service accepts as a password.
func acrCreds(ctx context.Context, client *http.Client, ca *repo.CloudAuth, host, scheme, clientID, secret string) (cloudCred, error) {
	tenant := ca.TenantID
	if tenant == "" {
		tenant = os.Getenv("AZURE_TENANT_ID")
	}
	aad, err := entraToken(ctx, client, tenant, clientID, secret)
	if err != nil {
		return cloudCred{}, err
	}
	form := url.Values{"grant_type": {"access_token"}, "service": {host}, "access_token": {aad}}
	if tenant != "" {
		form.Set("tenant", tenant)
	}
	var out struct {
		RefreshToken string `json:"refresh_token"`
	}
	if err := postForm(ctx, client, scheme+"://"+host+"/oauth2/exchange", form, &out); err != nil {
		return cloudCred{}, fmt.Errorf("exchange the Entra ID token: %w", err)
	}
	if out.RefreshToken == "" {
		return cloudCred{}, errors.New("ACR returned no refresh token")
	}
	return cloudCred{username: acrUsername, password: out.RefreshToken, expires: jwtExpiry(out.RefreshToken, 3*time.Hour)}, nil
}

// entraToken gets an access token for ACR from Entra ID.
func entraToken(ctx context.Context, client *http.Client, tenant, clientID, secret string) (string, error) {
	tokenFile := os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
	if secret == "" && tokenFile == "" {
		// Managed identity (or whatever else the environment offers).
		cred, err := azidentity.NewDefaultAzureCredential(&azidentity.DefaultAzureCredentialOptions{TenantID: tenant})
		if err != nil {
			return "", err
		}
		t, err := cred.GetToken(ctx, policy.TokenRequestOptions{Scopes: []string{acrScope}})
		return t.Token, err
	}
	if clientID == "" {
		clientID = os.Getenv("AZURE_CLIENT_ID")
	}
	if tenant == "" || clientID == "" {
		return "", errors.New("set cloudAuth.tenantID (or AZURE_TENANT_ID) and the client ID (remote.username or AZURE_CLIENT_ID)")
	}
	form := url.Values{"grant_type": {"client_credentials"}, "client_id": {clientID}, "scope": {acrScope}}
	if secret != "" {
		form.Set("client_secret", secret)
	} else {
		// Workload identity: the projected service account token is the client assertion.
		assertion, err := os.ReadFile(tokenFile) //nolint:gosec // G703: the platform sets the path (AZURE_FEDERATED_TOKEN_FILE).
		if err != nil {
			return "", err
		}
		form.Set("client_assertion_type", "urn:ietf:params:oauth:client-assertion-type:jwt-bearer")
		form.Set("client_assertion", strings.TrimSpace(string(assertion)))
	}
	authority := os.Getenv("AZURE_AUTHORITY_HOST")
	if authority == "" {
		authority = defaultAuthority
	}
	var out struct {
		AccessToken string `json:"access_token"`
	}
	endpoint := strings.TrimSuffix(authority, "/") + "/" + url.PathEscape(tenant) + "/oauth2/v2.0/token"
	if err := postForm(ctx, client, endpoint, form, &out); err != nil {
		return "", fmt.Errorf("Entra ID token: %w", err) //nolint:staticcheck // a product name
	}
	if out.AccessToken == "" {
		return "", errors.New("no access token from Entra ID")
	}
	return out.AccessToken, nil
}

func postForm(ctx context.Context, client *http.Client, endpoint string, form url.Values, out any) error {
	// The host for messages comes from the endpoint, not from the request, which carries the form's secrets.
	host := endpoint
	if u, err := url.Parse(endpoint); err == nil {
		host = u.Host
	}
	// G704: the endpoint is the configured registry's, or the operator's Entra ID authority.
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, strings.NewReader(form.Encode())) //nolint:gosec
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	resp, err := client.Do(req) //nolint:gosec // G704: as above.
	if err != nil {
		return err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return err
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("%s returned HTTP %d: %.200s", host, resp.StatusCode, body)
	}
	return json.Unmarshal(body, out)
}

// jwtExpiry reads a JWT's exp claim without verifying it (only to know when to renew), or returns now plus def.
func jwtExpiry(token string, def time.Duration) time.Time {
	parts := strings.Split(token, ".")
	if len(parts) == 3 {
		if raw, err := base64.RawURLEncoding.DecodeString(parts[1]); err == nil {
			var c struct {
				Exp int64 `json:"exp"`
			}
			if json.Unmarshal(raw, &c) == nil && c.Exp > 0 {
				return time.Unix(c.Exp, 0)
			}
		}
	}
	return time.Now().Add(def)
}
