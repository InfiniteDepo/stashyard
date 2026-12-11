// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/pathmatch"
)

// MaxCITokenLifetime caps keys issued by a keyless CI exchange.
const MaxCITokenLifetime = 12 * time.Hour

// TrustRule lets CI jobs exchange an OIDC token from a trusted issuer for a short-lived key of a service account
// (requirements §7.2, keyless CI).
type TrustRule struct {
	ID       int64  `json:"-"`
	Name     string `json:"name"`
	Issuer   string `json:"issuer"`
	Audience string `json:"audience"`
	// Claims maps claim names to glob patterns that must all match, e.g. {"repository": "example-org/example-repo",
	// "ref": "refs/heads/main"}. Patterns use * and ** as in path patterns.
	Claims         map[string]string `json:"claims"`
	ServiceAccount string            `json:"serviceAccount"`
	// Repositories and ReadOnly narrow the issued key further.
	Repositories  []string  `json:"repositories"`
	ReadOnly      bool      `json:"readOnly"`
	TokenLifetime Duration  `json:"tokenLifetime"`
	CreatedAt     time.Time `json:"createdAt"`
	UpdatedAt     time.Time `json:"updatedAt"`

	serviceAccountID int64
}

// ServiceAccountID returns the id of the rule's service account.
func (r *TrustRule) ServiceAccountID() int64 { return r.serviceAccountID }

// MatchClaims reports whether every claim pattern of the rule matches the token's claims. Only string claims can
// match.
func (r *TrustRule) MatchClaims(claims map[string]any) bool {
	for k, pattern := range r.Claims {
		v, ok := claims[k].(string)
		if !ok || !pathmatch.Match(pattern, v) {
			return false
		}
	}
	return true
}

func (r *TrustRule) validate() error {
	if !nameRE.MatchString(r.Name) {
		return invalid("trust rule name %q must be 1-128 characters of a-z, 0-9, '.', '_' and '-'", r.Name)
	}
	u, err := url.Parse(r.Issuer)
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return invalid("issuer %q must be an https URL", r.Issuer)
	}
	if r.Audience == "" {
		return invalid("audience is required")
	}
	if len(r.Claims) == 0 {
		return invalid("at least one claim pattern is required, so that not every job of the issuer is trusted")
	}
	if r.TokenLifetime == 0 {
		r.TokenLifetime = Duration(time.Hour)
	}
	if r.TokenLifetime < Duration(time.Minute) || time.Duration(r.TokenLifetime) > MaxCITokenLifetime {
		return invalid("tokenLifetime must be between 1m and %s", MaxCITokenLifetime)
	}
	if r.Repositories == nil {
		r.Repositories = []string{}
	}
	return nil
}

func (s *Store) serviceAccountID(ctx context.Context, q pgx.Tx, name string) (int64, error) {
	var (
		id   int64
		kind string
	)
	err := q.QueryRow(ctx, "SELECT id, kind FROM users WHERE username = $1", strings.ToLower(name)).Scan(&id, &kind)
	if errors.Is(err, pgx.ErrNoRows) || (err == nil && kind != KindService) {
		return 0, invalid("serviceAccount %q is not a service account", name)
	}
	return id, err
}

// PutTrustRule creates or replaces a trust rule.
func (s *Store) PutTrustRule(ctx context.Context, r *TrustRule) (*TrustRule, error) {
	if err := r.validate(); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		sa, err := s.serviceAccountID(ctx, tx, r.ServiceAccount)
		if err != nil {
			return err
		}
		_, err = tx.Exec(ctx, `INSERT INTO ci_trust_rules (name, issuer, audience, claims, service_account_id,
				repositories, read_only, token_lifetime)
			VALUES ($1, $2, $3, $4, $5, $6, $7, make_interval(secs => $8))
			ON CONFLICT (name) DO UPDATE SET issuer = excluded.issuer, audience = excluded.audience,
				claims = excluded.claims, service_account_id = excluded.service_account_id,
				repositories = excluded.repositories, read_only = excluded.read_only,
				token_lifetime = excluded.token_lifetime, updated_at = now()`,
			r.Name, r.Issuer, r.Audience, r.Claims, sa, r.Repositories, r.ReadOnly, time.Duration(r.TokenLifetime).Seconds())
		return err
	})
	if err != nil {
		return nil, err
	}
	return s.GetTrustRule(ctx, r.Name)
}

const trustColumns = `r.id, r.name, r.issuer, r.audience, r.claims, u.username, r.service_account_id, r.repositories,
	r.read_only, extract(epoch FROM r.token_lifetime)::bigint, r.created_at, r.updated_at`

func scanTrust(row pgx.Row) (*TrustRule, error) {
	var (
		r    TrustRule
		secs int64
	)
	err := row.Scan(&r.ID, &r.Name, &r.Issuer, &r.Audience, &r.Claims, &r.ServiceAccount, &r.serviceAccountID,
		&r.Repositories, &r.ReadOnly, &secs, &r.CreatedAt, &r.UpdatedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("trust rule %w", ErrNotFound)
	}
	r.TokenLifetime = Duration(time.Duration(secs) * time.Second)
	return &r, err
}

// GetTrustRule returns a trust rule by name.
func (s *Store) GetTrustRule(ctx context.Context, name string) (*TrustRule, error) {
	return scanTrust(s.pool.QueryRow(ctx, "SELECT "+trustColumns+
		" FROM ci_trust_rules r JOIN users u ON u.id = r.service_account_id WHERE r.name = $1", name))
}

// ListTrustRules returns the trust rules, all of them or those of one issuer.
func (s *Store) ListTrustRules(ctx context.Context, issuer string) ([]*TrustRule, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+trustColumns+
		" FROM ci_trust_rules r JOIN users u ON u.id = r.service_account_id WHERE $1 = '' OR r.issuer = $1 ORDER BY r.name", issuer)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*TrustRule{}
	for rows.Next() {
		r, err := scanTrust(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// DeleteTrustRule removes a trust rule.
func (s *Store) DeleteTrustRule(ctx context.Context, name string) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM ci_trust_rules WHERE name = $1", name)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("trust rule %w", ErrNotFound)
	}
	return nil
}
