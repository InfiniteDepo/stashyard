// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"fmt"
	"slices"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
	"go.yaml.in/yaml/v3"
)

// TokenPolicy limits API key lifetimes (requirements §7.2).
type TokenPolicy struct {
	// MaxLifetime is the longest lifetime a user may choose. Groups can raise or lower it for their members.
	MaxLifetime time.Duration `yaml:"maxLifetime"`
	// DefaultLifetime applies when the user does not choose; it is capped at the effective maximum.
	DefaultLifetime time.Duration `yaml:"defaultLifetime"`
	// AllowNonExpiring permits keys without an expiry date.
	AllowNonExpiring bool `yaml:"allowNonExpiring"`
	// SSOInactivityLimit stops the keys of SSO and LDAP users whose identity provider has not vouched for them (a
	// sign-in, a refreshed OIDC token, a directory sync) for this long, until they sign in again. It bounds how long
	// the keys of a user removed at the provider keep working (User.KeyBlock). Default 90 days; 0 turns it off.
	SSOInactivityLimit time.Duration `yaml:"ssoInactivityLimit"`
}

// UnmarshalYAML accepts lifetimes in days ("365d") as well as Go durations, keeps fields that are not set, and
// rejects unknown keys like the rest of the configuration.
func (p *TokenPolicy) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind != yaml.MappingNode {
		return fmt.Errorf("line %d: tokens must be a mapping", n.Line)
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k, v := n.Content[i], n.Content[i+1]
		var err error
		switch k.Value {
		case "maxLifetime":
			p.MaxLifetime, err = ParseDuration(v.Value)
		case "defaultLifetime":
			p.DefaultLifetime, err = ParseDuration(v.Value)
		case "allowNonExpiring":
			err = v.Decode(&p.AllowNonExpiring)
		case "ssoInactivityLimit":
			p.SSOInactivityLimit, err = ParseDuration(v.Value)
		default:
			err = errors.New("unknown field")
		}
		if err != nil {
			return fmt.Errorf("line %d: %s: %w", v.Line, k.Value, err)
		}
	}
	return nil
}

// NewToken is the input to CreateToken.
type NewToken struct {
	Name string `json:"name"`
	// Repositories limits the key to these repository names or patterns; empty means all its owner can access.
	Repositories []string `json:"repositories"`
	ReadOnly     bool     `json:"readOnly"`
	// At most one of ExpiresAt, ExpiresIn and NeverExpires; none means the default lifetime.
	ExpiresAt    *time.Time `json:"expiresAt"`
	ExpiresIn    *Duration  `json:"expiresIn"`
	NeverExpires bool       `json:"neverExpires"`
	// NotAfter caps the expiry, e.g. at the expiry of the key used to create this one.
	NotAfter *time.Time `json:"-"`
}

// MaxLifetime returns the effective maximum key lifetime for a user (see Lifetimes).
func (s *Store) MaxLifetime(ctx context.Context, userID int64, pol TokenPolicy) (time.Duration, error) {
	maxLife, _, err := s.Lifetimes(ctx, userID, pol)
	return maxLife, err
}

// Lifetimes returns the effective maximum and default key lifetimes for a user. The groups that count are the
// user's groups (manual and SSO) and, for a service account, its owner group. Each is worked out on its own:
//
//   - maximum: the largest tokenMaxLifetime of those groups, if any sets one; else the global maximum;
//   - default: the largest tokenDefaultLifetime of those groups, if any sets one; else the global default;
//
// and the default is then capped at the maximum.
func (s *Store) Lifetimes(ctx context.Context, userID int64, pol TokenPolicy) (maxLife, defLife time.Duration, err error) {
	var maxSecs, defSecs *int64
	err = s.pool.QueryRow(ctx, `SELECT max(extract(epoch FROM g.token_max_lifetime))::bigint,
			max(extract(epoch FROM g.token_default_lifetime))::bigint FROM groups g
		JOIN users u ON u.id = $1
		WHERE g.id = u.owner_group_id OR g.id IN (SELECT group_id FROM group_members WHERE user_id = $1)`,
		userID).Scan(&maxSecs, &defSecs)
	if err != nil {
		return 0, 0, err
	}
	maxLife, defLife = pol.MaxLifetime, pol.DefaultLifetime
	if maxSecs != nil {
		maxLife = time.Duration(*maxSecs) * time.Second
	}
	if defSecs != nil {
		defLife = time.Duration(*defSecs) * time.Second
	}
	return maxLife, min(defLife, maxLife), nil
}

// expiry works out a new key's expiry from the request and the policy.
func (s *Store) expiry(ctx context.Context, userID int64, in NewToken, pol TokenPolicy, now time.Time) (*time.Time, error) {
	set := 0
	for _, b := range []bool{in.ExpiresAt != nil, in.ExpiresIn != nil, in.NeverExpires} {
		if b {
			set++
		}
	}
	if set > 1 {
		return nil, invalid("set at most one of expiresAt, expiresIn and neverExpires")
	}
	maxLife, defLife, err := s.Lifetimes(ctx, userID, pol)
	if err != nil {
		return nil, err
	}
	if in.NeverExpires {
		if in.NotAfter != nil {
			return nil, invalid("a key created with an expiring key must expire too")
		}
		if !pol.AllowNonExpiring {
			return nil, invalid("keys without an expiry are not allowed on this server")
		}
		return nil, nil
	}
	var exp time.Time
	switch {
	case in.ExpiresAt != nil:
		exp = *in.ExpiresAt
	case in.ExpiresIn != nil:
		exp = now.Add(time.Duration(*in.ExpiresIn))
	default:
		exp = now.Add(defLife)
	}
	if !exp.After(now) {
		return nil, invalid("the expiry must be in the future")
	}
	if exp.Sub(now) > maxLife+time.Minute {
		return nil, invalid("the expiry is beyond the maximum key lifetime of %s", fmtDays(maxLife))
	}
	if in.NotAfter != nil && exp.After(*in.NotAfter) {
		if in.ExpiresAt != nil || in.ExpiresIn != nil {
			return nil, invalid("the expiry is after that of the key used to create it (%s)", in.NotAfter.UTC().Format(time.RFC3339))
		}
		exp = *in.NotAfter
	}
	exp = exp.UTC().Truncate(time.Second)
	return &exp, nil
}

func fmtDays(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", d/(24*time.Hour))
	}
	return d.String()
}

func validateTokenInput(in NewToken) error {
	if strings.TrimSpace(in.Name) == "" || len(in.Name) > 128 || strings.ContainsAny(in.Name, "\r\n\x00") {
		return invalid("a key needs a name of 1-128 bytes on one line")
	}
	for _, p := range in.Repositories {
		if p == "" || len(p) > 1024 {
			return invalid("repository patterns must be 1-1024 bytes")
		}
	}
	return nil
}

// CreateToken creates an API key for the user and returns its secret, which is not stored and cannot be shown
// again. origin is "api" or "ci".
func (s *Store) CreateToken(ctx context.Context, userID int64, in NewToken, pol TokenPolicy, origin string) (string, *Token, error) {
	if err := validateTokenInput(in); err != nil {
		return "", nil, err
	}
	exp, err := s.expiry(ctx, userID, in, pol, time.Now())
	if err != nil {
		return "", nil, err
	}
	if in.Repositories == nil {
		in.Repositories = []string{}
	}
	secret, hash := newSecret(TokenPrefix)
	var id int64
	err = s.pool.QueryRow(ctx, `INSERT INTO tokens (user_id, name, hash, hint, repositories, read_only, origin, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, $7, $8) RETURNING id`,
		userID, in.Name, hash, hint(secret), in.Repositories, in.ReadOnly, origin, exp).Scan(&id)
	if err != nil {
		return "", nil, err
	}
	t, err := s.GetToken(ctx, id)
	return secret, t, err
}

// CreateCIToken creates a short-lived key for a keyless CI exchange, bypassing the user-facing lifetime policy.
func (s *Store) CreateCIToken(ctx context.Context, userID int64, name string, repos []string, readOnly bool, life time.Duration) (string, *Token, error) {
	if repos == nil {
		repos = []string{}
	}
	secret, hash := newSecret(TokenPrefix)
	var id int64
	err := s.pool.QueryRow(ctx, `INSERT INTO tokens (user_id, name, hash, hint, repositories, read_only, origin, expires_at)
		VALUES ($1, $2, $3, $4, $5, $6, 'ci', now() + make_interval(secs => $7)) RETURNING id`,
		userID, name, hash, hint(secret), repos, readOnly, life.Seconds()).Scan(&id)
	if err != nil {
		return "", nil, err
	}
	t, err := s.GetToken(ctx, id)
	return secret, t, err
}

//nolint:gosec // G101: column names, not credentials.
const tokenColumns = `t.id, u.username, t.name, t.hint, t.repositories, t.read_only, t.origin, t.expires_at,
	t.created_at, t.last_used_at, coalesce(t.last_used_ip, ''), t.known_networks, t.user_id, t.disabled_at`

func scanToken(row pgx.Row) (*Token, error) {
	var t Token
	err := row.Scan(&t.ID, &t.Owner, &t.Name, &t.Hint, &t.Repositories, &t.ReadOnly, &t.Origin, &t.ExpiresAt,
		&t.CreatedAt, &t.LastUsedAt, &t.LastUsedIP, &t.KnownNetworks, &t.userID, &t.DisabledAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("token %w", ErrNotFound)
	}
	return &t, err
}

// GetToken returns a key by id.
func (s *Store) GetToken(ctx context.Context, id int64) (*Token, error) {
	return scanToken(s.pool.QueryRow(ctx, "SELECT "+tokenColumns+" FROM tokens t JOIN users u ON u.id = t.user_id WHERE t.id = $1", id))
}

// TokenFilter selects keys in ListTokens. Zero fields do not filter.
type TokenFilter struct {
	UserID int64
	// Owner is a username.
	Owner  string
	Origin string
	// ExpiringWithin selects keys that expire within this duration from now (and have not expired yet).
	ExpiringWithin time.Duration
	// Query matches key names, case-insensitively.
	Query string
	Limit int
}

// ListTokens returns keys matching f, newest first.
func (s *Store) ListTokens(ctx context.Context, f TokenFilter) ([]*Token, error) {
	if f.Limit <= 0 || f.Limit > 1000 {
		f.Limit = 1000
	}
	var within *float64
	if f.ExpiringWithin > 0 {
		v := f.ExpiringWithin.Seconds()
		within = &v
	}
	rows, err := s.pool.Query(ctx, "SELECT "+tokenColumns+` FROM tokens t JOIN users u ON u.id = t.user_id
		WHERE ($1 = 0 OR t.user_id = $1) AND ($2 = '' OR u.username = $2) AND ($3 = '' OR t.origin = $3)
		  AND ($4::float8 IS NULL OR (t.expires_at > now() AND t.expires_at <= now() + make_interval(secs => $4)))
		  AND ($5 = '' OR t.name ILIKE '%' || $5 || '%')
		ORDER BY t.created_at DESC, t.id DESC LIMIT $6`,
		f.UserID, strings.ToLower(f.Owner), f.Origin, within, f.Query, f.Limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*Token{}
	for rows.Next() {
		t, err := scanToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// RevokeToken deletes a key. It stops working on every node at once.
func (s *Store) RevokeToken(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM tokens WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("token %w", ErrNotFound)
	}
	return nil
}

// RotateToken replaces a key's secret, keeping its name and scope, and renews its expiry for the same lifetime it
// had (capped at the owner's current maximum). The old secret stops working at once.
func (s *Store) RotateToken(ctx context.Context, id int64, pol TokenPolicy) (string, *Token, error) {
	return s.RotateTokenWith(ctx, id, pol, RotateOptions{})
}

// RotateOptions limit the expiry a rotation gives a key, for a rotation requested with an API key.
type RotateOptions struct {
	// KeepExpiry keeps the key's current expiry instead of renewing it, for a key rotating itself: a key cannot
	// extend its own life. A key that never expires is rotated as by RotateToken.
	KeepExpiry bool
	// NotAfter, if set, caps the new expiry: the expiry of the key that requested the rotation, so a key cannot
	// give another key a longer life than its own.
	NotAfter *time.Time
}

// RotateTokenWith is RotateToken with the expiry limited by o.
func (s *Store) RotateTokenWith(ctx context.Context, id int64, pol TokenPolicy, o RotateOptions) (string, *Token, error) {
	t, err := s.GetToken(ctx, id)
	if err != nil {
		return "", nil, err
	}
	if t.Origin != OriginAPI {
		return "", nil, invalid("only API keys can be rotated")
	}
	var exp *time.Time
	if o.KeepExpiry && t.ExpiresAt != nil {
		exp = t.ExpiresAt
	} else {
		in := NewToken{Name: t.Name, NeverExpires: t.ExpiresAt == nil}
		if t.ExpiresAt != nil {
			maxLife, err := s.MaxLifetime(ctx, t.userID, pol)
			if err != nil {
				return "", nil, err
			}
			life := Duration(min(t.ExpiresAt.Sub(t.CreatedAt), maxLife))
			in.ExpiresIn = &life
		}
		if exp, err = s.expiry(ctx, t.userID, in, pol, time.Now()); err != nil {
			return "", nil, err
		}
	}
	if o.NotAfter != nil && (exp == nil || exp.After(*o.NotAfter)) {
		exp = o.NotAfter
	}
	secret, hash := newSecret(TokenPrefix)
	tag, err := s.pool.Exec(ctx, `UPDATE tokens SET hash = $2, hint = $3, expires_at = $4, created_at = now(),
		last_used_at = NULL, last_used_ip = NULL WHERE id = $1`, id, hash, hint(secret), exp)
	if err != nil {
		return "", nil, err
	}
	if tag.RowsAffected() == 0 {
		return "", nil, fmt.Errorf("token %w", ErrNotFound)
	}
	t, err = s.GetToken(ctx, id)
	return secret, t, err
}

// ResolveToken returns the unexpired, enabled key with this secret and its owner.
func (s *Store) ResolveToken(ctx context.Context, secret string) (*Token, *User, error) {
	t, err := scanToken(s.pool.QueryRow(ctx, "SELECT "+tokenColumns+` FROM tokens t JOIN users u ON u.id = t.user_id
		WHERE t.hash = $1 AND (t.expires_at IS NULL OR t.expires_at > now()) AND t.disabled_at IS NULL`, Hash(secret)))
	if err != nil {
		return nil, nil, err
	}
	u, err := s.GetUserByID(ctx, t.userID)
	if err != nil {
		return nil, nil, err
	}
	return t, u, nil
}

// Reasons a key's use is a use pattern change.
const (
	// UseNewNetwork is a use from a network none of the key's recent uses came from.
	UseNewNetwork = "new-network"
	// UseIdle is the first use after the key was idle for a long time.
	UseIdle = "idle"
)

// maxKnownNetworks is how many networks of recent uses a key remembers.
const maxKnownNetworks = 16

// TokenUse is one use of a key, for RecordTokenUse.
type TokenUse struct {
	IP string
	// Network is the network of IP that use patterns compare, e.g. 192.0.2.0/24.
	Network string
	// Reasons are the changes the caller expects from the key it read: UseNewNetwork, UseIdle. Empty for an
	// ordinary use.
	Reasons []string
	// Interval skips an ordinary use's write if the key's use was recorded less than this long ago (by another
	// node) and its network is known; a different address in a known network does not count.
	Interval time.Duration
	// IdleAfter is the idle time that makes a use a change; 0 means never.
	IdleAfter time.Duration
}

// TokenUseChange is a use pattern change RecordTokenUse found, with the key's state before the use.
type TokenUseChange struct {
	// Reasons is empty when the use changed nothing, including when another node recorded the change first.
	Reasons       []string
	LastUsedAt    *time.Time
	LastUsedIP    string
	KnownNetworks []string
}

// appendNetwork adds $3 to a key's known networks unless it is there, keeping the newest maxKnownNetworks.
var appendNetwork = fmt.Sprintf(`CASE WHEN $3 = ANY(t.known_networks) THEN t.known_networks
	ELSE (t.known_networks || $3::text)[greatest(1, cardinality(t.known_networks) + 2 - %d):] END`, maxKnownNetworks)

// RecordTokenUse records a key's use: when and from which address it was last used, and the networks of its recent
// uses. An ordinary use (no Reasons) is one conditional update, skipped when the key's use was recorded within the
// interval and its network is known. A use the caller expects to change the pattern locks the key's row and compares
// with the stored state, so that of several nodes seeing the same change, exactly one reports it. The first use of
// a key is not a change: it has no known networks and no last use yet.
func (s *Store) RecordTokenUse(ctx context.Context, id int64, use TokenUse) (TokenUseChange, error) {
	if len(use.Reasons) == 0 {
		_, err := s.pool.Exec(ctx, `UPDATE tokens t SET last_used_at = now(), last_used_ip = $2, known_networks = `+appendNetwork+`
			WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < now() - make_interval(secs => $4)
				OR NOT ($3 = ANY(known_networks)))`,
			id, use.IP, use.Network, use.Interval.Seconds())
		return TokenUseChange{}, err
	}
	var (
		ch   TokenUseChange
		now  time.Time
		next []string
	)
	err := s.pool.QueryRow(ctx, `WITH old AS (
			SELECT id, last_used_at, coalesce(last_used_ip, '') AS ip, known_networks FROM tokens WHERE id = $1 FOR UPDATE)
		UPDATE tokens t SET last_used_at = now(), last_used_ip = $2, known_networks = `+appendNetwork+`
		FROM old WHERE t.id = old.id
		RETURNING old.last_used_at, old.ip, old.known_networks, t.known_networks, now()`,
		id, use.IP, use.Network).Scan(&ch.LastUsedAt, &ch.LastUsedIP, &ch.KnownNetworks, &next, &now)
	if errors.Is(err, pgx.ErrNoRows) {
		return ch, nil // revoked meanwhile
	}
	if err != nil {
		return ch, err
	}
	if len(ch.KnownNetworks) > 0 && !slices.Contains(ch.KnownNetworks, use.Network) && slices.Contains(use.Reasons, UseNewNetwork) {
		ch.Reasons = append(ch.Reasons, UseNewNetwork)
	}
	if use.IdleAfter > 0 && ch.LastUsedAt != nil && now.Sub(*ch.LastUsedAt) >= use.IdleAfter && slices.Contains(use.Reasons, UseIdle) {
		ch.Reasons = append(ch.Reasons, UseIdle)
	}
	return ch, nil
}

// Sessions.

// CreateSession starts a portal session and returns the cookie value. Only its hash is stored.
func (s *Store) CreateSession(ctx context.Context, userID int64, ttl time.Duration, ip, userAgent string) (string, time.Time, error) {
	secret, hash := newSecret("")
	if len(userAgent) > 512 {
		userAgent = userAgent[:512]
	}
	var exp time.Time
	err := s.pool.QueryRow(ctx, `INSERT INTO sessions (user_id, hash, expires_at, ip, user_agent)
		VALUES ($1, $2, now() + make_interval(secs => $3), $4, $5) RETURNING expires_at`,
		userID, hash, ttl.Seconds(), ip, userAgent).Scan(&exp)
	return secret, exp, err
}

// ResolveSession returns the user of an unexpired session.
func (s *Store) ResolveSession(ctx context.Context, secret string) (*User, error) {
	var uid int64
	err := s.pool.QueryRow(ctx, "SELECT user_id FROM sessions WHERE hash = $1 AND expires_at > now()", Hash(secret)).Scan(&uid)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("session %w", ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, uid)
}

// DeleteSession ends a session.
func (s *Store) DeleteSession(ctx context.Context, secret string) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE hash = $1", Hash(secret))
	return err
}

// Prune deletes expired sessions, and keys that expired more than keep ago (they stay listed for a while so
// owners can see what expired).
func (s *Store) Prune(ctx context.Context, keep time.Duration) (int64, error) {
	a, err := s.pool.Exec(ctx, "DELETE FROM sessions WHERE expires_at < now()")
	if err != nil {
		return 0, err
	}
	b, err := s.pool.Exec(ctx, "DELETE FROM tokens WHERE expires_at < now() - make_interval(secs => $1)", keep.Seconds())
	if err != nil {
		return 0, err
	}
	c, err := s.pool.Exec(ctx, "DELETE FROM sso_replay WHERE expires_at < now()")
	return a.RowsAffected() + b.RowsAffected() + c.RowsAffected(), err
}
