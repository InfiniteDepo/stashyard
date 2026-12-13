// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"fmt"
	"time"

	"github.com/jackc/pgx/v5"
)

// Users removed at their identity provider (requirements §7.2). Stashyard learns of a removal only when it asks
// the provider: at sign-in, when it refreshes a stored OIDC token, or in an LDAP directory sync. Between those,
// KeyBlock decides whether the API keys of an SSO or LDAP user still work.

// KeyBlock returns why the API keys of u must not work, or "" if they may: the provider refused to refresh the
// user's token, or (with inactivity > 0) the provider has not vouched for the user, by a sign-in or otherwise, for
// longer than inactivity. Local users and service accounts are never blocked here.
func (u *User) KeyBlock(inactivity time.Duration, now time.Time) string {
	if u.Source == SourceLocal || u.Kind != KindUser {
		return ""
	}
	if u.IdPRejectedAt != nil {
		return "the identity provider no longer confirms the key's owner; they must sign in to Stashyard again"
	}
	if inactivity <= 0 {
		return ""
	}
	last := u.CreatedAt
	for _, t := range []*time.Time{u.LastLoginAt, u.IdPConfirmedAt} {
		if t != nil && t.After(last) {
			last = *t
		}
	}
	if now.Sub(last) > inactivity {
		return fmt.Sprintf("the key's owner has not signed in for more than %s; they must sign in to Stashyard again",
			days(inactivity))
	}
	return ""
}

// days writes d in whole days when it is one, as configured ("90d"), and as a Go duration otherwise.
func days(d time.Duration) string {
	if d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%dd", d/(24*time.Hour))
	}
	return d.String()
}

// ConfirmExternalUsers records that the identity provider still knows these users.
func (s *Store) ConfirmExternalUsers(ctx context.Context, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	_, err := s.pool.Exec(ctx, "UPDATE users SET idp_confirmed_at = now() WHERE id = ANY($1) AND source <> 'local'", ids)
	return err
}

// RejectExternalUser records that the identity provider refused the user: their API keys stop working and their
// sessions end until they sign in again, which clears the mark. The stored refresh token is dropped.
func (s *Store) RejectExternalUser(ctx context.Context, userID int64) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, "UPDATE users SET idp_rejected_at = now() WHERE id = $1 AND source <> 'local'", userID); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", userID); err != nil {
			return err
		}
		_, err := tx.Exec(ctx, "DELETE FROM idp_refresh_tokens WHERE user_id = $1", userID)
		return err
	})
}

// sameSealed matches the stored sealed token with $2, a sealed value read earlier, also when "stashyard admin
// rewrap" has re-wrapped it since with another master key: re-wrapping keeps the ciphertext, the value's last part,
// whose random nonce makes it unique to one sealing.
const sameSealed = `regexp_replace(sealed, '^.*:', '') = regexp_replace($2, '^.*:', '')`

// RejectExternalUserToken is RejectExternalUser for a periodic check: it rejects the user only if the token the
// check used, sealed, is still the stored one. A sign-in that stored a new token meanwhile wins, and false is
// returned.
func (s *Store) RejectExternalUserToken(ctx context.Context, userID int64, sealed string) (bool, error) {
	rejected := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM idp_refresh_tokens WHERE user_id = $1 AND "+sameSealed, userID, sealed)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET idp_rejected_at = now() WHERE id = $1 AND source <> 'local'", userID); err != nil {
			return err
		}
		_, err = tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", userID)
		rejected = err == nil
		return err
	})
	return rejected && err == nil, err
}

// ReplaceRefreshToken stores next, sealed, in place of old and marks the token checked, only if old is still the
// stored one (re-wrapped or not); it reports whether it did. A periodic check uses it so a token stored by a
// sign-in meanwhile is kept, while the token the provider issued in exchange for old is not lost to a rewrap.
// When next is old (the provider kept the token), the stored value is kept as it is: it may have been re-wrapped
// since old was read, and writing old back would undo that.
func (s *Store) ReplaceRefreshToken(ctx context.Context, userID int64, old, next string) (bool, error) {
	tag, err := s.pool.Exec(ctx, `UPDATE idp_refresh_tokens SET sealed = CASE WHEN $3 = $2 THEN sealed ELSE $3 END,
		checked_at = now() WHERE user_id = $1 AND `+sameSealed, userID, old, next)
	return tag.RowsAffected() == 1, err
}

// RefreshToken is a user's stored OIDC refresh token or GitHub OAuth token, sealed with the secrets key.
type RefreshToken struct {
	UserID   int64
	Username string
	// ExternalID is the user's id at the provider.
	ExternalID string
	Provider   string
	Sealed     string
}

// GetRefreshToken returns the user's stored token.
func (s *Store) GetRefreshToken(ctx context.Context, userID int64) (*RefreshToken, error) {
	var t RefreshToken
	err := s.pool.QueryRow(ctx, `SELECT r.user_id, u.username, coalesce(u.external_id, ''), r.provider, r.sealed
		FROM idp_refresh_tokens r JOIN users u ON u.id = r.user_id WHERE r.user_id = $1`, userID).
		Scan(&t.UserID, &t.Username, &t.ExternalID, &t.Provider, &t.Sealed)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("refresh token %w", ErrNotFound)
	}
	return &t, err
}

// PutRefreshToken stores the sealed refresh token the user's provider issued at sign-in or at the last refresh.
func (s *Store) PutRefreshToken(ctx context.Context, userID int64, provider, sealed string) error {
	_, err := s.pool.Exec(ctx, `INSERT INTO idp_refresh_tokens (user_id, provider, sealed) VALUES ($1, $2, $3)
		ON CONFLICT (user_id) DO UPDATE SET provider = $2, sealed = $3, checked_at = now()`, userID, provider, sealed)
	return err
}

// DeleteRefreshToken forgets the user's refresh token.
func (s *Store) DeleteRefreshToken(ctx context.Context, userID int64) error {
	_, err := s.pool.Exec(ctx, "DELETE FROM idp_refresh_tokens WHERE user_id = $1", userID)
	return err
}

// RefreshTokens lists the stored refresh tokens of enabled users, oldest check first. Tokens of providers not in
// keep (no longer configured to check) are deleted.
func (s *Store) RefreshTokens(ctx context.Context, keep []string) ([]RefreshToken, error) {
	if _, err := s.pool.Exec(ctx, "DELETE FROM idp_refresh_tokens WHERE NOT (provider = ANY($1))", keep); err != nil {
		return nil, err
	}
	rows, err := s.pool.Query(ctx, `SELECT r.user_id, u.username, coalesce(u.external_id, ''), r.provider, r.sealed
		FROM idp_refresh_tokens r JOIN users u ON u.id = r.user_id WHERE NOT u.disabled ORDER BY r.checked_at`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (RefreshToken, error) {
		var t RefreshToken
		err := row.Scan(&t.UserID, &t.Username, &t.ExternalID, &t.Provider, &t.Sealed)
		return t, err
	})
}
