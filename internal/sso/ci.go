// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/coreos/go-oidc/v3/oidc"
	"golang.org/x/sync/singleflight"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// ErrUntrusted means no trust rule accepts the presented CI token.
var ErrUntrusted = errors.New("the CI token is not trusted by any rule")

// ErrInvalidToken, which wraps ErrUntrusted, means the token itself is bad: it does not parse, no rule names its
// issuer, or it does not verify. Callers count these as failed token checks (hardening).
var ErrInvalidToken = fmt.Errorf("%w: invalid token", ErrUntrusted)

// ErrNoMatchingRule, which wraps ErrUntrusted, means a token that verifies matches no rule, or the rule's service
// account is disabled: configuration, not a guess, so callers do not count it.
var ErrNoMatchingRule = fmt.Errorf("%w: no rule matches", ErrUntrusted)

// CIExchange verifies OIDC tokens from CI systems (GitHub Actions, Azure DevOps, GitLab and others) against the
// trust rules and issues short-lived keys (requirements §7.2, keyless CI).
type CIExchange struct {
	store  *iam.Store
	client *http.Client
	now    func() time.Time

	// Hardening: each issuer is discovered on its own (discover), so one slow to answer holds up only its own
	// tokens, and a failed discovery is remembered for discoveryRetry.
	discover  singleflight.Group
	mu        sync.Mutex
	providers map[string]*oidc.Provider
	failed    map[string]discoveryFailure
}

type discoveryFailure struct {
	err error
	at  time.Time
}

const (
	// discoveryRetry is how long a failed discovery is reused before the issuer is asked again.
	discoveryRetry = time.Minute
	// discoveryTimeout bounds one discovery, which no single caller's cancellation stops.
	discoveryTimeout = 30 * time.Second
)

// NewCIExchange returns a CIExchange. client reaches the issuers; nil means a default client.
func NewCIExchange(store *iam.Store, client *http.Client) *CIExchange {
	if client == nil {
		client = &http.Client{Timeout: 30 * time.Second}
	}
	return &CIExchange{store: store, client: client, now: time.Now, providers: map[string]*oidc.Provider{},
		failed: map[string]discoveryFailure{}}
}

// provider returns iss's discovered provider. Callers for the same issuer share one discovery, and each stops
// waiting when its own ctx ends. Only issuers some trust rule names get here, so the maps stay small.
func (c *CIExchange) provider(ctx context.Context, iss string) (*oidc.Provider, error) {
	c.mu.Lock()
	p, ok := c.providers[iss]
	f, failed := c.failed[iss]
	c.mu.Unlock()
	if ok {
		return p, nil
	}
	if failed && c.now().Sub(f.at) < discoveryRetry {
		return nil, f.err
	}
	ch := c.discover.DoChan(iss, func() (any, error) {
		dctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discoveryTimeout)
		defer cancel()
		p, err := oidc.NewProvider(oidc.ClientContext(dctx, c.client), iss)
		c.mu.Lock()
		defer c.mu.Unlock()
		if err != nil {
			c.failed[iss] = discoveryFailure{err: err, at: c.now()}
			return nil, err
		}
		c.providers[iss] = p
		delete(c.failed, iss)
		return p, nil
	})
	select {
	case r := <-ch:
		if r.Err != nil {
			return nil, r.Err
		}
		p, _ := r.Val.(*oidc.Provider)
		return p, nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// unverifiedIssuer reads the iss claim to pick the rules to verify against; the signature is checked afterwards.
func unverifiedIssuer(raw string) (string, error) {
	parts := strings.Split(raw, ".")
	if len(parts) != 3 {
		return "", errors.New("not a JWT")
	}
	b, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", errors.New("not a JWT")
	}
	var c struct {
		Iss string `json:"iss"`
	}
	if err := json.Unmarshal(b, &c); err != nil || c.Iss == "" {
		return "", errors.New("the token has no issuer")
	}
	return c.Iss, nil
}

// Result is the outcome of an exchange.
type Result struct {
	Rule   *iam.TrustRule
	Secret string
	Token  *iam.Token
	// Subject is the CI token's sub claim, for the audit log.
	Subject string
}

// Exchange verifies raw and, if a trust rule accepts it, issues a key for the rule's service account.
func (c *CIExchange) Exchange(ctx context.Context, raw string) (*Result, error) {
	iss, err := unverifiedIssuer(raw)
	if err != nil {
		return nil, httpx.Publicf("%w: %w", ErrInvalidToken, err) // a token that does not parse: the caller's own input
	}
	rules, err := c.store.ListTrustRules(ctx, iss)
	if err != nil {
		return nil, err
	}
	if len(rules) == 0 {
		return nil, httpx.Publicf("%w: no rule for issuer %s", ErrInvalidToken, iss)
	}
	p, err := c.provider(ctx, iss)
	if err != nil {
		return nil, fmt.Errorf("discover issuer %s: %w", iss, err)
	}
	tok, err := p.Verifier(&oidc.Config{SkipClientIDCheck: true}).Verify(oidc.ClientContext(ctx, c.client), raw)
	if err != nil {
		// The verifier's error may hold the issuer's key set address and network errors: only the audit log has it.
		kind := ErrInvalidToken
		if strings.Contains(err.Error(), "fetching keys") {
			// The issuer's key set could not be fetched (go-oidc flattens that error): no fault of the token's.
			kind = ErrUntrusted
		}
		return nil, fmt.Errorf("%w: %w", httpx.Publicf("%w: the token does not verify", kind), err)
	}
	var claims map[string]any
	if err := tok.Claims(&claims); err != nil {
		return nil, err
	}
	for _, r := range rules {
		if !slices.Contains(tok.Audience, r.Audience) || !r.MatchClaims(claims) {
			continue
		}
		sa, err := c.store.GetUserByID(ctx, r.ServiceAccountID())
		if err != nil {
			return nil, err
		}
		if sa.Disabled {
			return nil, httpx.Publicf("%w: service account %s is disabled", ErrNoMatchingRule, sa.Username)
		}
		life := min(time.Duration(r.TokenLifetime), iam.MaxCITokenLifetime)
		secret, t, err := c.store.CreateCIToken(ctx, sa.ID, "ci:"+r.Name, r.Repositories, r.ReadOnly, life)
		if err != nil {
			return nil, err
		}
		return &Result{Rule: r, Secret: secret, Token: t, Subject: tok.Subject}, nil
	}
	return nil, ErrNoMatchingRule
}
