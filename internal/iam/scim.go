// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"
)

// SCIM provisioning (requirements §7.2, ADR 0019): an identity provider's SCIM client creates, changes, disables
// and deletes users and groups through package scim, with a token bound to one provider. Everything here is scoped
// to that provider: a SCIM client never sees or changes another provider's users or groups, local users, or
// groups not linked to its provider.

// SCIMTokenPrefix starts every SCIM token secret. It differs from TokenPrefix, so neither kind of credential is
// mistaken for the other.
const SCIMTokenPrefix = "syscim_"

// SCIMToken is a SCIM bearer token, without its secret.
type SCIMToken struct {
	ID int64 `json:"id"`
	// Provider names the OIDC or SAML provider whose users and groups the token manages.
	Provider   string     `json:"provider"`
	Name       string     `json:"name"`
	Hint       string     `json:"hint"`
	CreatedBy  string     `json:"createdBy"`
	CreatedAt  time.Time  `json:"createdAt"`
	LastUsedAt *time.Time `json:"lastUsedAt,omitempty"`
}

// SCIMError is a refusal a SCIM client is told about with an HTTP status and a scimType (RFC 7644 §3.12). It wraps
// the matching iam error (ErrExists, ErrInvalid, ErrNotFound).
type SCIMError struct {
	Status int
	Type   string
	Detail string
	// Cause is a more specific error, if any (a *LastAdminError).
	Cause error
}

func (e *SCIMError) Error() string { return e.Detail }

// Unwrap returns the iam error of the same meaning, and the cause.
func (e *SCIMError) Unwrap() []error {
	kind := ErrInvalid
	switch e.Status {
	case http.StatusConflict:
		kind = ErrExists
	case http.StatusNotFound:
		kind = ErrNotFound
	}
	if e.Cause != nil {
		return []error{kind, e.Cause}
	}
	return []error{kind}
}

// LastAdminError refuses a SCIM change that would disable or delete the last enabled admin: only the bootstrap token
// could repair that.
type LastAdminError struct {
	Username string
}

func (e *LastAdminError) Error() string {
	return e.Username + " is the last enabled admin; SCIM cannot disable or delete them"
}

func scimConflict(format string, args ...any) error {
	return &SCIMError{Status: http.StatusConflict, Type: "uniqueness", Detail: fmt.Sprintf(format, args...)}
}

func scimInvalid(format string, args ...any) error {
	return &SCIMError{Status: http.StatusBadRequest, Type: "invalidValue", Detail: fmt.Sprintf(format, args...)}
}

var errSCIMNotFound = &SCIMError{Status: http.StatusNotFound, Detail: "resource not found"}

func scimHint(secret string) string { return secret[:len(SCIMTokenPrefix)+6] + "…" }

func validSCIMTokenInput(provider, name string) error {
	if !ProviderNameRE.MatchString(provider) {
		return invalid("provider must name an OIDC or SAML provider (1-32 characters of a-z, 0-9 and '-')")
	}
	if strings.TrimSpace(name) == "" || len(name) > 128 || strings.ContainsAny(name, "\r\n\x00") {
		return invalid("a SCIM token needs a name of 1-128 bytes on one line")
	}
	return nil
}

// CreateSCIMToken creates a SCIM token for provider and returns its secret, which is not stored and cannot be shown
// again.
func (s *Store) CreateSCIMToken(ctx context.Context, provider, name, createdBy string) (string, *SCIMToken, error) {
	if err := validSCIMTokenInput(provider, name); err != nil {
		return "", nil, err
	}
	secret, hash := newSecret(SCIMTokenPrefix)
	var id int64
	if err := s.pool.QueryRow(ctx, `INSERT INTO scim_tokens (provider, name, hash, hint, created_by)
		VALUES ($1, $2, $3, $4, $5) RETURNING id`, provider, name, hash, scimHint(secret), createdBy).Scan(&id); err != nil {
		return "", nil, err
	}
	t, err := s.GetSCIMToken(ctx, id)
	return secret, t, err
}

// RotateSCIMToken creates a new token for the provider of token id, with the same name. The old token keeps
// working until it is deleted, so the identity provider can be switched to the new one without a gap.
func (s *Store) RotateSCIMToken(ctx context.Context, id int64, createdBy string) (string, *SCIMToken, error) {
	old, err := s.GetSCIMToken(ctx, id)
	if err != nil {
		return "", nil, err
	}
	return s.CreateSCIMToken(ctx, old.Provider, old.Name, createdBy)
}

//nolint:gosec // G101: column names, not credentials.
const scimTokenColumns = "id, provider, name, hint, created_by, created_at, last_used_at"

func scanSCIMToken(row pgx.Row) (*SCIMToken, error) {
	var t SCIMToken
	err := row.Scan(&t.ID, &t.Provider, &t.Name, &t.Hint, &t.CreatedBy, &t.CreatedAt, &t.LastUsedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("SCIM token %w", ErrNotFound)
	}
	return &t, err
}

// GetSCIMToken returns a SCIM token by id.
func (s *Store) GetSCIMToken(ctx context.Context, id int64) (*SCIMToken, error) {
	return scanSCIMToken(s.pool.QueryRow(ctx, "SELECT "+scimTokenColumns+" FROM scim_tokens WHERE id = $1", id))
}

// ListSCIMTokens returns every SCIM token, by provider, newest first.
func (s *Store) ListSCIMTokens(ctx context.Context) ([]*SCIMToken, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+scimTokenColumns+" FROM scim_tokens ORDER BY provider, created_at DESC, id DESC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*SCIMToken{}
	for rows.Next() {
		t, err := scanSCIMToken(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}

// DeleteSCIMToken revokes a SCIM token; it stops working on every node at once.
func (s *Store) DeleteSCIMToken(ctx context.Context, id int64) error {
	tag, err := s.pool.Exec(ctx, "DELETE FROM scim_tokens WHERE id = $1", id)
	if err != nil {
		return err
	}
	if tag.RowsAffected() == 0 {
		return fmt.Errorf("SCIM token %w", ErrNotFound)
	}
	return nil
}

// ResolveSCIMToken returns the SCIM token with this secret, recording its use at most once a minute.
func (s *Store) ResolveSCIMToken(ctx context.Context, secret string) (*SCIMToken, error) {
	t, err := scanSCIMToken(s.pool.QueryRow(ctx, "SELECT "+scimTokenColumns+" FROM scim_tokens WHERE hash = $1", Hash(secret)))
	if err != nil {
		return nil, err
	}
	if t.LastUsedAt == nil || time.Since(*t.LastUsedAt) > time.Minute {
		if _, err := s.pool.Exec(ctx, `UPDATE scim_tokens SET last_used_at = now() WHERE id = $1
			AND (last_used_at IS NULL OR last_used_at < now() - interval '1 minute')`, t.ID); err != nil {
			return nil, err
		}
	}
	return t, nil
}

// SCIMScope is the provider a SCIM request acts for, and the source of its users ("saml:<provider>" or
// "oidc:<provider>").
type SCIMScope struct {
	Provider string
	Source   string
}

func (sc SCIMScope) membership() string { return SCIMSource(sc.Provider) }

// SCIMUser is a SCIM User resource's attributes as Stashyard keeps them.
type SCIMUser struct {
	// UserName is matched case-insensitively and, lowercased, becomes the username of a user SCIM creates. A later
	// change does not rename the user.
	UserName    string
	ExternalID  string
	DisplayName string
	Email       string
	// Active is SCIM's active attribute; nil keeps the user's state (a POST creates them active).
	Active *bool
}

// SCIMResult reports what a SCIM change did, for the audit log.
type SCIMResult struct {
	User *User
	// Created: a new user. Adopted: an existing user of the provider (one who signed in before) is now managed by
	// SCIM. Restored: a user SCIM deleted was created again.
	Created, Adopted, Restored bool
	// Disabled and Enabled report a change of the user's state; KeysDisabled, KeysEnabled and KeysRevoked count the
	// API keys it affected.
	Disabled, Enabled                      bool
	KeysDisabled, KeysEnabled, KeysRevoked int64
}

// scimKey is the lowercased userName that matches users, or an error if it cannot be a username.
func scimKey(userName string) (string, error) {
	key := strings.ToLower(strings.TrimSpace(userName))
	if !usernameRE.MatchString(key) {
		return "", scimInvalid("userName %q must be 1-256 characters of a-z, 0-9, '.', '_', '@', '+' and '-' "+
			"(compared case-insensitively), starting with a letter or digit", userName)
	}
	return key, nil
}

func (in *SCIMUser) validate() (string, error) {
	key, err := scimKey(in.UserName)
	if err != nil {
		return "", err
	}
	if err := validateProfile(key, in.DisplayName, in.Email); err != nil {
		return "", scimInvalid("%s", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	}
	if len(in.ExternalID) > 1024 || strings.ContainsAny(in.ExternalID, "\r\n\x00") {
		return "", scimInvalid("externalId must be a single line of at most 1024 bytes")
	}
	return key, nil
}

type matchedUser struct {
	id         int64
	username   string
	externalID string
	provider   *string
	deletedAt  *time.Time
}

// SCIMCreateUser serves a SCIM POST /Users. The userName is matched, case-insensitively, against the provider's
// existing users: their SAML name id or OIDC scimUserNameClaim at their last sign-in, their external id, or their
// username; and the externalId against their external id (the subject of their sign-ins). A user who signed in before is adopted; a user SCIM deleted is restored (enabled, without the keys
// that were revoked); a user SCIM already manages is a conflict, and so is a userName that matches two users (two
// accounts whose names differ only by case, say): neither is guessed between. Otherwise a user is created, without
// an external id until their first sign-in binds them (UpsertExternalUser).
func (s *Store) SCIMCreateUser(ctx context.Context, sc SCIMScope, in SCIMUser) (*SCIMResult, error) {
	key, err := in.validate()
	if err != nil {
		return nil, err
	}
	var (
		res *SCIMResult
		id  int64
	)
	err = s.scimTx(ctx, sc.Source, scimLocks{keys: []string{key, in.ExternalID}}, func(tx pgx.Tx, held scimLocks) error {
		res = &SCIMResult{}
		rows, err := tx.Query(ctx, `SELECT id, username, coalesce(external_id, ''), scim_provider, scim_deleted_at FROM users
			WHERE kind = 'user' AND source = $1 AND (idp_user_name = $2 OR lower(external_id) = $2 OR username = $2
				OR ($3 <> '' AND (external_id = $3 OR idp_subject_ids @> ARRAY[$3::text])))
			ORDER BY id FOR UPDATE`, sc.Source, key, in.ExternalID)
		if err != nil {
			return err
		}
		matches, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (matchedUser, error) {
			var m matchedUser
			err := row.Scan(&m.id, &m.username, &m.externalID, &m.provider, &m.deletedAt)
			return m, err
		})
		if err != nil {
			return err
		}
		switch {
		case len(matches) > 1:
			names := make([]string, len(matches))
			sameCase := true
			for i, m := range matches {
				names[i] = m.username
				sameCase = sameCase && strings.ToLower(m.externalID) == key
			}
			if sameCase {
				return scimConflict("userName %q matches %d existing users of provider %s whose ids differ only by case "+
					"(%s); an admin must merge or delete the extra accounts before SCIM can manage this user", in.UserName,
					len(matches), sc.Provider, strings.Join(names, ", "))
			}
			return scimConflict("userName %q matches more than one existing user of provider %s (%s); an admin must "+
				"resolve this before SCIM can manage the user", in.UserName, sc.Provider, strings.Join(names, ", "))
		case len(matches) == 1:
			m := matches[0]
			if m.provider != nil && *m.provider == sc.Provider && m.deletedAt == nil {
				return scimConflict("user %q already exists (id %d)", in.UserName, m.id)
			}
			id = m.id
			res.Adopted, res.Restored = m.deletedAt == nil, m.deletedAt != nil
			if _, err := tx.Exec(ctx, `UPDATE users SET scim_provider = $2, scim_user_name = $3, scim_external_id = nullif($4, ''),
				idp_user_name = $5, display_name = $6, email = $7, updated_at = now() WHERE id = $1`,
				id, sc.Provider, in.UserName, in.ExternalID, key, in.DisplayName, in.Email); err != nil {
				return err
			}
			if res.Restored {
				// The deletion revoked the user's keys and sessions; the account comes back without them.
				// SCIM enables only a disable it made: a user an admin disabled stays disabled.
				if _, err := tx.Exec(ctx, `UPDATE users SET scim_deleted_at = NULL, scim_disabled_at = NULL,
					disabled = CASE WHEN scim_disabled_at IS NOT NULL THEN false ELSE disabled END WHERE id = $1`, id); err != nil {
					return err
				}
			}
		default:
			err := tx.QueryRow(ctx, `INSERT INTO users (username, display_name, email, source, scim_provider, scim_user_name,
				scim_external_id, idp_user_name) VALUES ($1, $2, $3, $4, $5, $6, nullif($7, ''), $1) RETURNING id`,
				key, in.DisplayName, in.Email, sc.Source, sc.Provider, in.UserName, in.ExternalID).Scan(&id)
			if isUniqueViolation(err) {
				var src string
				_ = tx.QueryRow(ctx, "SELECT source FROM users WHERE username = $1", key).Scan(&src)
				return scimConflict("the username %q is taken by another account (source %s), which SCIM provider %s "+
					"cannot manage", key, src, sc.Provider)
			}
			if err != nil {
				return err
			}
			res.Created = true
		}
		if err := s.applyActive(ctx, tx, id, in.Active == nil || *in.Active, res, held); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	// A merge may have taken the user since: return the account they are now.
	res.User, err = s.scimUserNow(ctx, id, "")
	return res, err
}

// scimLocks are the advisory locks a SCIM change of users holds. scimTx takes them at the start of the transaction,
// in one order and before any row lock: the match locks (lockSCIMMatch) on keys, then the last-admin lock. Taking
// one after a row lock could deadlock with a transaction that holds it and waits for the row.
type scimLocks struct {
	keys  []string
	admin bool
}

// has reports whether the match lock on key is held.
func (l scimLocks) has(key string) bool {
	return key == "" || slices.Contains(lowerNonEmpty(l.keys), strings.ToLower(key))
}

// errRelock asks scimTx to run the transaction again, holding more locks: what a change needs is known only once
// its rows are read, and then it is too late to take them.
type errRelock struct{ more scimLocks }

func (e *errRelock) Error() string { return "iam: the change needs more locks than it holds" }

// scimTx runs f in a transaction that first takes locks, and again with more if f asks for them (errRelock).
func (s *Store) scimTx(ctx context.Context, source string, locks scimLocks, f func(tx pgx.Tx, held scimLocks) error) error {
	for attempt := 1; ; attempt++ {
		err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
			if err := lockSCIMMatch(ctx, tx, source, locks.keys...); err != nil {
				return err
			}
			if locks.admin {
				if err := lockLastAdmin(ctx, tx); err != nil {
					return err
				}
			}
			return f(tx, locks)
		})
		var re *errRelock
		if !errors.As(err, &re) {
			return err
		}
		if attempt == 5 { // the rows keep changing under it
			return fmt.Errorf("iam: SCIM change of a user that keeps changing; retry: %w", err)
		}
		locks = scimLocks{keys: append(slices.Clip(locks.keys), re.more.keys...), admin: locks.admin || re.more.admin}
	}
}

// applyActive gives the user the state SCIM's active attribute asks for. active=false disables the user: their
// sessions end, their stored refresh token is dropped, the user.disabled webhook fires, and their API keys are
// disabled (not revoked: identity providers send active=false for reversible cases too). active=true enables a user
// SCIM disabled, with their keys. A user an admin disabled stays disabled: SCIM does not override that. Disabling an
// enabled admin needs the last-admin lock (held.admin); without it, applyActive asks for a retry holding it.
func (s *Store) applyActive(ctx context.Context, tx pgx.Tx, id int64, active bool, res *SCIMResult, held scimLocks) error {
	var (
		username        string
		admin, disabled bool
		scimDisabled    *time.Time
	)
	if err := tx.QueryRow(ctx, "SELECT username, admin, disabled, scim_disabled_at FROM users WHERE id = $1 FOR UPDATE", id).
		Scan(&username, &admin, &disabled, &scimDisabled); err != nil {
		return err
	}
	if !active && admin && !disabled {
		// Disables of admins run one at a time, under the last-admin lock, taken before any row lock: each counts
		// the enabled admins after the one before it committed.
		if !held.admin {
			return &errRelock{more: scimLocks{admin: true}}
		}
		var enabled int
		if err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE admin AND NOT disabled").Scan(&enabled); err != nil {
			return err
		}
		if enabled <= 1 {
			la := &LastAdminError{Username: username}
			return &SCIMError{Status: http.StatusBadRequest, Type: "invalidValue", Detail: la.Error(), Cause: la}
		}
	}
	switch {
	case !active && scimDisabled == nil && disabled:
		// An admin disabled the user: that stays their decision, which SCIM's active=true must not undo, so SCIM
		// does not take the disable over. The keys already stop with their disabled owner. SCIM's request is
		// recorded: an admin who enables the user gets it applied (UpdateUser).
		if _, err := tx.Exec(ctx, `UPDATE users SET scim_inactive_requested_at = coalesce(scim_inactive_requested_at, now())
			WHERE id = $1`, id); err != nil {
			return err
		}
	case !active && scimDisabled == nil:
		if _, err := tx.Exec(ctx, "UPDATE users SET disabled = true, scim_disabled_at = now(), updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		res.Disabled = true
		if s.userDisabled != nil {
			if err := s.userDisabled(ctx, tx, username); err != nil {
				return err
			}
		}
		for _, q := range []string{"DELETE FROM sessions WHERE user_id = $1", "DELETE FROM idp_refresh_tokens WHERE user_id = $1"} {
			if _, err := tx.Exec(ctx, q, id); err != nil {
				return err
			}
		}
		tag, err := tx.Exec(ctx, "UPDATE tokens SET disabled_at = now() WHERE user_id = $1 AND disabled_at IS NULL", id)
		if err != nil {
			return err
		}
		res.KeysDisabled = tag.RowsAffected()
	case active && scimDisabled != nil:
		if _, err := tx.Exec(ctx, "UPDATE users SET disabled = false, scim_disabled_at = NULL, updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		res.Enabled = disabled
		tag, err := tx.Exec(ctx, "UPDATE tokens SET disabled_at = NULL WHERE user_id = $1 AND disabled_at IS NOT NULL", id)
		if err != nil {
			return err
		}
		res.KeysEnabled = tag.RowsAffected()
	case active:
		// SCIM no longer asks for the user to be inactive (an admin's disable, if any, stays).
		if _, err := tx.Exec(ctx, `UPDATE users SET scim_inactive_requested_at = NULL
			WHERE id = $1 AND scim_inactive_requested_at IS NOT NULL`, id); err != nil {
			return err
		}
	}
	return nil
}

// applySCIMInactive disables the user as SCIM's active=false does, in place of an admin's enable (UpdateUser): their
// API keys are disabled with them, and SCIM's active=true enables both.
func applySCIMInactive(ctx context.Context, tx pgx.Tx, id int64) error {
	if _, err := tx.Exec(ctx, `UPDATE users SET disabled = true, scim_disabled_at = now(), scim_inactive_requested_at = NULL,
		updated_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE tokens SET disabled_at = now() WHERE user_id = $1 AND disabled_at IS NULL", id)
	return err
}

// enableSCIMDisabled runs when an admin enables a user: the keys SCIM disabled with them work again, and the SCIM
// marks are cleared.
func enableSCIMDisabled(ctx context.Context, tx pgx.Tx, id int64) error {
	if _, err := tx.Exec(ctx, "UPDATE users SET scim_disabled_at = NULL, scim_deleted_at = NULL WHERE id = $1", id); err != nil {
		return err
	}
	_, err := tx.Exec(ctx, "UPDATE tokens SET disabled_at = NULL WHERE user_id = $1 AND disabled_at IS NOT NULL", id)
	return err
}

// scimUserWhere selects the users a SCIM client sees: the ones its provider manages, except those it deleted.
const scimUserWhere = " WHERE u.scim_provider = $1 AND u.scim_deleted_at IS NULL "

// scimUserIDs maps SCIM user ids to user ids: the SCIM id of a user SCIM created that was merged into an existing
// account at sign-in (mergeProvisioned) names that account. The order is kept, and duplicates are dropped: a
// member listed twice (or under an old and a new id) would make the INSERT ... ON CONFLICT DO UPDATE fail.
func scimUserIDs(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, ids []int64) ([]int64, error) {
	if len(ids) == 0 {
		return ids, nil
	}
	rows, err := q.Query(ctx, `SELECT coalesce(a.user_id, x.id) FROM unnest($1::bigint[]) WITH ORDINALITY x (id, n)
		LEFT JOIN scim_user_aliases a ON a.old_id = x.id ORDER BY x.n`, ids)
	if err != nil {
		return nil, err
	}
	out, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	return uniqueIDs(out), err
}

// uniqueIDs drops repeated ids, keeping the first of each.
func uniqueIDs(ids []int64) []int64 {
	seen := make(map[int64]bool, len(ids))
	return slices.DeleteFunc(ids, func(id int64) bool {
		dup := seen[id]
		seen[id] = true
		return dup
	})
}

func scimUserID(ctx context.Context, q interface {
	Query(context.Context, string, ...any) (pgx.Rows, error)
}, id int64) (int64, error) {
	ids, err := scimUserIDs(ctx, q, []int64{id})
	if err != nil {
		return 0, err
	}
	return ids[0], nil
}

// relockMerged sets *id to the user scimID names and runs lock, which reads and locks that user. If lock finds no
// such user because a merge deleted them while it waited (the alias committed with the delete), it resolves scimID
// again and, if that names another user now, runs lock once more.
func relockMerged(ctx context.Context, tx pgx.Tx, scimID int64, id *int64, lock func() error) error {
	var err error
	if *id, err = scimUserID(ctx, tx, scimID); err != nil {
		return err
	}
	err = lock()
	if !errors.Is(err, errSCIMNotFound) {
		return err
	}
	again, rerr := scimUserID(ctx, tx, scimID)
	if rerr != nil {
		return rerr
	}
	if again == *id {
		return err
	}
	*id = again
	return lock()
}

// ResolveSCIMUserID returns the user id a SCIM user id names: itself, or the user it was merged into.
func (s *Store) ResolveSCIMUserID(ctx context.Context, id int64) (int64, error) {
	return scimUserID(ctx, s.pool, id)
}

// scimUserRead is a test hook: it runs before a user, or their groups, is read by SCIM id outside a transaction
// (scimUserNow, SCIMUserGroupIDs), where a merge that commits meanwhile is seen.
var scimUserRead func()

// scimUserNow reads the user a SCIM id names now: itself, or the user it was merged into (mergeSCIMUser), with the
// conditions of where (on u; the SCIM id is $1, its other arguments follow). The id is resolved in the statement
// that reads the user, so both see one snapshot: resolved by a statement of its own, a merge committing between the
// two would leave the read with the id of the user it deleted, and a live user would be "not found".
func (s *Store) scimUserNow(ctx context.Context, scimID int64, where string, args ...any) (*User, error) {
	if scimUserRead != nil {
		scimUserRead()
	}
	return scanUser(s.pool.QueryRow(ctx, "SELECT "+userColumns+userFrom+`WHERE u.id = coalesce(
		(SELECT a.user_id FROM scim_user_aliases a WHERE a.old_id = $1), $1)`+where, append([]any{scimID}, args...)...))
}

// SCIMUserGroupIDs returns the ids of the groups of the user a SCIM id names now (itself, or the user it was merged
// into), by id. The id is resolved in the statement that reads the memberships, as scimUserNow does: a merge
// committing between the two would have moved them away from the user a separate lookup named.
func (s *Store) SCIMUserGroupIDs(ctx context.Context, scimID int64) ([]int64, error) {
	if scimUserRead != nil {
		scimUserRead()
	}
	rows, err := s.pool.Query(ctx, `SELECT group_id FROM group_members WHERE user_id = coalesce(
		(SELECT a.user_id FROM scim_user_aliases a WHERE a.old_id = $1), $1) ORDER BY group_id`, scimID)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// SCIMGetUser returns a user the provider manages by id (the SCIM id).
func (s *Store) SCIMGetUser(ctx context.Context, sc SCIMScope, id int64) (*User, error) {
	u, err := s.scimUserNow(ctx, id, " AND u.scim_provider = $2 AND u.scim_deleted_at IS NULL", sc.Provider)
	if errors.Is(err, ErrNotFound) {
		return nil, errSCIMNotFound
	}
	return u, err
}

// SCIMCond is one "attribute eq value" condition of a SCIM filter; conditions are joined with "and".
type SCIMCond struct {
	Attr  string
	Value string
}

// scimFilterSQL turns conditions on attrs (SCIM attribute name to SQL expression; one ending in "!" compares
// lowercased, one ending in "#" is a number, and one ending in "@" is a SCIM user id, which names the user it was
// merged into, if any) into SQL appended to a WHERE clause, with arguments numbered from next.
func scimFilterSQL(conds []SCIMCond, attrs map[string]string, next int) (string, []any, error) {
	var (
		b    strings.Builder
		args []any
	)
	for _, c := range conds {
		expr, ok := attrs[c.Attr]
		if !ok {
			return "", nil, &SCIMError{Status: http.StatusBadRequest, Type: "invalidFilter",
				Detail: fmt.Sprintf("filtering on %q is not supported", c.Attr)}
		}
		v, cond := any(c.Value), " AND %[1]s = $%[2]d"
		switch {
		case strings.HasSuffix(expr, "!"):
			expr, v = strings.TrimSuffix(expr, "!"), strings.ToLower(c.Value)
		case strings.HasSuffix(expr, "#"), strings.HasSuffix(expr, "@"):
			n, err := strconv.ParseInt(c.Value, 10, 64)
			if err != nil {
				n = -1 // matches nothing
			}
			if strings.HasSuffix(expr, "@") { // resolved in the statement, as scimUserNow does
				cond = " AND %[1]s = coalesce((SELECT a.user_id FROM scim_user_aliases a WHERE a.old_id = $%[2]d), $%[2]d)"
			}
			expr, v = expr[:len(expr)-1], n
		}
		fmt.Fprintf(&b, cond, expr, next)
		args = append(args, v)
		next++
	}
	return b.String(), args, nil
}

var scimUserAttrs = map[string]string{"username": "u.idp_user_name!", "externalid": "u.scim_external_id", "id": "u.id@"}

// SCIMListUsers returns the provider's users matching conds, by id, from the 1-based start, at most count, and how
// many match in all.
func (s *Store) SCIMListUsers(ctx context.Context, sc SCIMScope, conds []SCIMCond, start, count int) ([]*User, int, error) {
	where, args, err := scimFilterSQL(conds, scimUserAttrs, 2)
	if err != nil {
		return nil, 0, err
	}
	args = append([]any{sc.Provider}, args...)
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM users u"+scimUserWhere+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out := []*User{}
	if count == 0 {
		return out, total, nil
	}
	rows, err := s.pool.Query(ctx, "SELECT "+userColumns+userFrom+scimUserWhere+where+
		fmt.Sprintf(" ORDER BY u.id OFFSET %d LIMIT %d", start-1, count), args...)
	if err != nil {
		return nil, 0, err
	}
	defer rows.Close()
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, 0, err
		}
		out = append(out, u)
	}
	return out, total, rows.Err()
}

// SCIMReplaceUser serves a SCIM PUT of a user the provider manages. A new userName must not match another user of
// the provider. It changes the name the user is matched by, never their username: that names them in the audit
// log, in what they uploaded and in grants.
func (s *Store) SCIMReplaceUser(ctx context.Context, sc SCIMScope, id int64, in SCIMUser) (*SCIMResult, error) {
	return s.SCIMPatchUser(ctx, sc, id, func(*User) (SCIMUser, error) { return in, nil })
}

// SCIMPatchUser serves a SCIM PATCH of a user the provider manages, as SCIMReplaceUser does with the attributes
// patch returns. patch gets the user as they are, read and locked in the transaction that applies its result, so
// concurrent PATCHes of one user apply one after the other and none undoes another.
func (s *Store) SCIMPatchUser(ctx context.Context, sc SCIMScope, scimID int64, patch func(cur *User) (SCIMUser, error)) (*SCIMResult, error) {
	var (
		res *SCIMResult
		id  int64
	)
	err := s.scimTx(ctx, sc.Source, scimLocks{}, func(tx pgx.Tx, held scimLocks) error {
		res = &SCIMResult{}
		var cur *User
		err := relockMerged(ctx, tx, scimID, &id, func() error {
			var err error
			cur, err = scanUser(tx.QueryRow(ctx, "SELECT "+userColumns+userFrom+scimUserWhere+"AND u.id = $2 FOR UPDATE OF u",
				sc.Provider, id))
			if errors.Is(err, ErrNotFound) {
				return errSCIMNotFound
			}
			return err
		})
		if err != nil {
			return err
		}
		in, err := patch(cur)
		if err != nil {
			return err
		}
		key, err := in.validate()
		if err != nil {
			return err
		}
		oldExternalID := ""
		if cur.SCIM != nil {
			oldExternalID = cur.SCIM.ExternalID
		}
		// A new name or externalId is matched against sign-ins: hold its match locks, as SCIM's POST and a sign-in do.
		changed := []string{}
		if key != cur.idpUserName {
			changed = append(changed, key)
		}
		if in.ExternalID != oldExternalID {
			changed = append(changed, in.ExternalID)
		}
		for _, k := range changed {
			if !held.has(k) {
				return &errRelock{more: scimLocks{keys: changed}}
			}
		}
		if key != cur.idpUserName {
			var other string
			err := tx.QueryRow(ctx, `SELECT username FROM users WHERE kind = 'user' AND source = $1 AND id <> $2
				AND (idp_user_name = $3 OR lower(external_id) = $3 OR username = $3) LIMIT 1`, sc.Source, id, key).Scan(&other)
			if err == nil {
				return scimConflict("userName %q matches another user (%s)", in.UserName, other)
			}
			if !errors.Is(err, pgx.ErrNoRows) {
				return err
			}
		}
		_, err = tx.Exec(ctx, `UPDATE users SET scim_user_name = $2, scim_external_id = nullif($3, ''), idp_user_name = $4,
			display_name = $5, email = $6, updated_at = now() WHERE id = $1`,
			id, in.UserName, in.ExternalID, key, in.DisplayName, in.Email)
		if isUniqueViolation(err) {
			return scimConflict("userName %q matches another user of this provider", in.UserName)
		}
		if err != nil {
			return err
		}
		if cur.Subject == "" && in.ExternalID != "" && in.ExternalID != oldExternalID {
			// A user SCIM created who never signed in, given the immutable id of an existing account's sign-ins:
			// the same person. Merge them now, so SCIM's later changes reach that account.
			ids, err := firstIDs(ctx, tx, `SELECT id FROM users WHERE source = $1 AND kind = 'user' AND scim_provider IS NULL
				AND (external_id = $2 OR idp_subject_ids @> ARRAY[$2::text]) ORDER BY id LIMIT 2 FOR NO KEY UPDATE`,
				sc.Source, in.ExternalID)
			if err != nil {
				return err
			}
			if len(ids) == 1 {
				merged, err := s.mergeSCIMUserInto(ctx, tx, id, ids[0])
				if err != nil {
					return err
				}
				if merged {
					id, res.Adopted = ids[0], true
				}
			}
		}
		if in.Active != nil {
			if err := s.applyActive(ctx, tx, id, *in.Active, res, held); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	// A merge may have taken the user since: return the account they are now.
	res.User, err = s.scimUserNow(ctx, id, "")
	return res, err
}

// SCIMDeleteUser serves a SCIM DELETE: a soft delete. The user is disabled (as by active=false), their API keys
// and sessions are revoked, and SCIM's group memberships dropped; the account stays, for the audit log and the
// names of what they uploaded, and SCIM no longer sees it. A later POST of the same userName restores it.
func (s *Store) SCIMDeleteUser(ctx context.Context, sc SCIMScope, scimID int64) (*SCIMResult, error) {
	var (
		res *SCIMResult
		id  int64
	)
	err := s.scimTx(ctx, sc.Source, scimLocks{}, func(tx pgx.Tx, held scimLocks) error {
		res = &SCIMResult{}
		err := relockMerged(ctx, tx, scimID, &id, func() error {
			var one int
			err := tx.QueryRow(ctx, `SELECT 1 FROM users WHERE id = $1 AND scim_provider = $2 AND scim_deleted_at IS NULL
				FOR UPDATE`, id, sc.Provider).Scan(&one)
			if errors.Is(err, pgx.ErrNoRows) {
				return errSCIMNotFound
			}
			return err
		})
		if err != nil {
			return err
		}
		if err := s.applyActive(ctx, tx, id, false, res, held); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "UPDATE users SET scim_deleted_at = now(), updated_at = now() WHERE id = $1", id); err != nil {
			return err
		}
		tag, err := tx.Exec(ctx, "DELETE FROM tokens WHERE user_id = $1", id)
		if err != nil {
			return err
		}
		res.KeysRevoked = tag.RowsAffected()
		if err := removeSource(ctx, tx, "user_id", id, sc.membership()); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	// A merge may have taken the user since: return the account they are now.
	res.User, err = s.scimUserNow(ctx, id, "")
	return res, err
}

// RevokeDisabledTokens revokes the API keys that SCIM disabled with their owner more than after ago, while the owner
// is still disabled by SCIM, and returns them. A key disabled that long is not coming back: the identity provider has
// kept the user inactive. Each revocation is audited (OnAudit) in the transaction that deletes the key.
func (s *Store) RevokeDisabledTokens(ctx context.Context, after time.Duration) ([]*Token, error) {
	var out []*Token
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		rows, err := tx.Query(ctx, `DELETE FROM tokens t USING users u WHERE u.id = t.user_id
			AND t.disabled_at < now() - make_interval(secs => $1) AND u.disabled AND u.scim_disabled_at IS NOT NULL
			RETURNING t.id, u.username, t.name, t.hint, t.disabled_at`, after.Seconds())
		if err != nil {
			return err
		}
		out, err = pgx.CollectRows(rows, func(row pgx.CollectableRow) (*Token, error) {
			var t Token
			err := row.Scan(&t.ID, &t.Owner, &t.Name, &t.Hint, &t.DisabledAt)
			return &t, err
		})
		if err != nil {
			return err
		}
		for _, t := range out {
			if err := s.record(ctx, tx, "token.revoke", t.Owner, map[string]any{"token": t.ID, "name": t.Name,
				"reason": "disabled by SCIM for " + after.String()}); err != nil {
				return err
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return out, nil
}

// OrphanedOwnerGroups returns the names of the groups among ids that own service accounts and have no enabled
// member left: no one can manage those accounts' keys any more (the keys themselves keep working).
func (s *Store) OrphanedOwnerGroups(ctx context.Context, ids []int64) ([]string, error) {
	if len(ids) == 0 {
		return nil, nil
	}
	rows, err := s.pool.Query(ctx, `SELECT g.name FROM groups g WHERE g.id = ANY($1)
		AND EXISTS (SELECT 1 FROM users sa WHERE sa.owner_group_id = g.id)
		AND NOT EXISTS (SELECT 1 FROM group_members m JOIN users u ON u.id = m.user_id WHERE m.group_id = g.id AND NOT u.disabled)
		ORDER BY g.name`, ids)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

// Groups.

// GroupSCIM links a group to an identity provider's SCIM group.
type GroupSCIM struct {
	// Provider names the OIDC or SAML provider.
	Provider string `json:"provider"`
	// DisplayName is the SCIM group's displayName, compared case-insensitively.
	DisplayName string `json:"displayName"`
	// ExternalID is the externalId the SCIM client gave the group; output only.
	ExternalID string `json:"externalId,omitempty"`
	// Created is set when the SCIM client created the group (rather than an admin mapping an existing one to it); it
	// then owns the group's name and description. Output only.
	Created bool `json:"created,omitempty"`
}

// linkGroup maps group id to provider l.Provider's SCIM group l.DisplayName. A group already linked to another
// provider must be unlinked first; one SCIM created keeps its link. The group is locked FOR UPDATE only when the
// link changes: an unchanged link (an admin's save of the group as it is) takes no lock a merge would wait for.
func linkGroup(ctx context.Context, tx pgx.Tx, id int64, l GroupSCIM) error {
	var (
		provider, display *string
		created           bool
	)
	const q = "SELECT scim_provider, scim_display_name, scim_created FROM groups WHERE id = $1"
	unchanged := func() bool {
		return provider != nil && *provider == l.Provider && strings.EqualFold(*display, l.DisplayName)
	}
	if err := tx.QueryRow(ctx, q, id).Scan(&provider, &display, &created); err != nil {
		return err
	}
	if unchanged() {
		return nil
	}
	if err := tx.QueryRow(ctx, q+" FOR UPDATE", id).Scan(&provider, &display, &created); err != nil {
		return err
	}
	if unchanged() {
		return nil
	}
	if provider != nil && *provider != l.Provider {
		return invalid("the group is linked to the SCIM group %q of provider %s; unlink it first", *display, *provider)
	}
	if created {
		return invalid("the group was created by the SCIM client of provider %s, which manages its displayName", *provider)
	}
	if provider != nil {
		// Another SCIM group of the same provider: the old one's members leave with it.
		if err := removeSource(ctx, tx, "group_id", id, SCIMSource(*provider)); err != nil {
			return err
		}
	}
	_, err := tx.Exec(ctx, `UPDATE groups SET scim_provider = $2, scim_display_name = $3, scim_external_id = NULL,
		updated_at = now() WHERE id = $1`, id, l.Provider, l.DisplayName)
	if isUniqueViolation(err) {
		return fmt.Errorf("another group is linked to the SCIM group %q of provider %s: %w", l.DisplayName, l.Provider, ErrExists)
	}
	return err
}

// LinkGroupSCIM maps an existing group to a provider's SCIM group by displayName: the SCIM client then finds the
// group and manages the memberships it adds (never the members added by hand or by SSO claims). It is the only way
// a SCIM client gets a group it did not create: groups are never matched by name.
func (s *Store) LinkGroupSCIM(ctx context.Context, name string, l GroupSCIM) (*Group, error) {
	if !ProviderNameRE.MatchString(l.Provider) {
		return nil, invalid("provider must name an OIDC or SAML provider (1-32 characters of a-z, 0-9 and '-')")
	}
	if err := validSCIMDisplayName(l.DisplayName); err != nil {
		return nil, err
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var id int64
		err := tx.QueryRow(ctx, "SELECT id FROM groups WHERE name = $1", name).Scan(&id)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("group %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if err := linkGroup(ctx, tx, id, l); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, name)
}

// UnlinkGroupSCIM ends a group's link to a SCIM group: the memberships the SCIM client added end, and a group it
// created becomes an ordinary group. A group that is not linked is left as it is.
func (s *Store) UnlinkGroupSCIM(ctx context.Context, name string) (*Group, error) {
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var (
			id       int64
			provider *string
		)
		err := tx.QueryRow(ctx, "SELECT id, scim_provider FROM groups WHERE name = $1 FOR UPDATE", name).Scan(&id, &provider)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("group %w", ErrNotFound)
		}
		if err != nil || provider == nil {
			return err
		}
		if err := unlinkGroup(ctx, tx, id, *provider); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetGroup(ctx, name)
}

func unlinkGroup(ctx context.Context, tx pgx.Tx, id int64, provider string) error {
	if _, err := tx.Exec(ctx, `UPDATE groups SET scim_provider = NULL, scim_display_name = NULL, scim_external_id = NULL,
		scim_created = false, updated_at = now() WHERE id = $1`, id); err != nil {
		return err
	}
	return removeSource(ctx, tx, "group_id", id, SCIMSource(provider))
}

// SCIMMember is a member of a SCIM group: a user the provider manages.
type SCIMMember struct {
	ID       int64
	UserName string
}

// SCIMGroup is a SCIM Group resource: the group and the members the SCIM client added.
type SCIMGroup struct {
	Group   *Group
	Members []SCIMMember
}

// SCIMGroupChange is a SCIM change of a group: nil fields are kept. Replace, if set, is the complete member list;
// Add and Remove change it. Members are SCIM user ids.
type SCIMGroupChange struct {
	DisplayName *string
	ExternalID  *string
	Replace     *[]int64
	Add         []int64
	Remove      []int64
}

// groupNameFor turns a SCIM displayName into a group name: lowercased, with every run of other characters than
// a-z, 0-9, '.', '_' and '-' turned into '-'.
func groupNameFor(display string) string {
	var b strings.Builder
	dash := false
	for _, r := range strings.ToLower(display) {
		ok := (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-'
		if !ok {
			if !dash && b.Len() > 0 {
				b.WriteByte('-')
			}
			dash = true
			continue
		}
		b.WriteRune(r)
		dash = false
	}
	n := strings.Trim(b.String(), "-._")
	if len(n) > 128 {
		n = strings.Trim(n[:128], "-._")
	}
	if n == "" {
		n = "scim-group"
	}
	return n
}

// suffixedGroupName is name with a short suffix that is the same for every push of the provider's SCIM group
// (a hash of the provider and the lowercased displayName), for when name is taken: "Dev Ops" and "Dev-Ops", or two
// displayNames without a letter or digit of a-z and 0-9, would otherwise make the same name.
func suffixedGroupName(name, provider, display string) string {
	sum := sha256.Sum256([]byte(provider + "\x00" + strings.ToLower(display)))
	suffix := "-" + hex.EncodeToString(sum[:4])
	if len(name) > 128-len(suffix) {
		name = strings.Trim(name[:128-len(suffix)], "-._")
	}
	return name + suffix
}

// nameSCIMGroup runs set (an INSERT or UPDATE of the group's name to its argument) with the name groupNameFor gives
// display or, if another group has that name, with suffixedGroupName's; each in a savepoint. It returns the name
// used, or set's error: a unique violation if both names are taken.
func nameSCIMGroup(ctx context.Context, tx pgx.Tx, provider, display string, set func(tx pgx.Tx, name string) error) (string, error) {
	name := groupNameFor(display)
	var err error
	for _, n := range []string{name, suffixedGroupName(name, provider, display)} {
		err = pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error { return set(tx, n) })
		if !isUniqueViolationOn(err, "groups_name_key") {
			return n, err
		}
	}
	return "", err
}

// checkSCIMMembers refuses member ids that are not users the provider manages.
func checkSCIMMembers(ctx context.Context, tx pgx.Tx, sc SCIMScope, ids []int64) error {
	if len(ids) == 0 {
		return nil
	}
	rows, err := tx.Query(ctx, `SELECT x FROM unnest($1::bigint[]) x WHERE NOT EXISTS (SELECT 1 FROM users u
		WHERE u.id = x AND u.scim_provider = $2 AND u.scim_deleted_at IS NULL)`, ids, sc.Provider)
	if err != nil {
		return err
	}
	bad, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	if len(bad) > 0 {
		return scimInvalid("member %d is not a user this provider provisioned", bad[0])
	}
	return nil
}

// SCIMCreateGroup serves a SCIM POST /Groups: it creates a group, named after the displayName, that the provider's
// SCIM client manages. A group of that name that is not linked to the provider is never taken over: that needs an
// admin's explicit link (LinkGroupSCIM), and the POST is a conflict that says so.
func (s *Store) SCIMCreateGroup(ctx context.Context, sc SCIMScope, display, externalID string, members []int64) (*SCIMGroup, error) {
	if err := validSCIMDisplayName(display); err != nil {
		return nil, scimInvalid("%s", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
	}
	var id int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		ch := SCIMGroupChange{Replace: &members}
		if err := lockSCIMMembers(ctx, tx, &ch); err != nil {
			return err
		}
		var name string
		err := tx.QueryRow(ctx, `SELECT name FROM groups WHERE scim_provider = $1
			AND (lower(scim_display_name) = lower($2) OR ($3 <> '' AND scim_external_id = $3)) LIMIT 1`,
			sc.Provider, display, externalID).Scan(&name)
		if err == nil {
			return scimConflict("group %q already exists for this provider (as %s)", display, name)
		}
		if !errors.Is(err, pgx.ErrNoRows) {
			return err
		}
		name, err = nameSCIMGroup(ctx, tx, sc.Provider, display, func(tx pgx.Tx, name string) error {
			return tx.QueryRow(ctx, `INSERT INTO groups (name, description, scim_provider, scim_display_name,
				scim_external_id, scim_created) VALUES ($1, $2, $3, $2, nullif($4, ''), true) RETURNING id`,
				name, display, sc.Provider, externalID).Scan(&id)
		})
		if isUniqueViolationOn(err, "groups_scim_display_name") {
			return scimConflict("group %q already exists for this provider", display)
		}
		if isUniqueViolation(err) {
			return scimConflict("the group names %s and %s are both taken", groupNameFor(display),
				suffixedGroupName(groupNameFor(display), sc.Provider, display))
		}
		if err != nil {
			return err
		}
		if err := setSCIMMembers(ctx, tx, sc, id, ch); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.SCIMGetGroup(ctx, sc, id, true)
}

// lockSCIMMembers resolves the user ids ch names (a merged user's id names the user it was merged into) and locks
// those users FOR KEY SHARE until the end of tx, so none of them is merged away (deleted) before their memberships
// are written: a merge that deleted one after it was resolved would otherwise fail the insert (foreign key) or miss
// the removal. A user merged away while it waited for the lock is resolved again. The caller takes this before it
// locks the group: a merge holds the user it deletes, then the group (its memberships move).
//
// FOR KEY SHARE is what the memberships' foreign key takes, only earlier: it blocks a delete, not the update a
// merge or a disable makes of the user it keeps.
func lockSCIMMembers(ctx context.Context, tx pgx.Tx, ch *SCIMGroupChange) error {
	resolve := func() ([]int64, error) {
		var err error
		if ch.Add, err = scimUserIDs(ctx, tx, ch.Add); err != nil {
			return nil, err
		}
		if ch.Remove, err = scimUserIDs(ctx, tx, ch.Remove); err != nil {
			return nil, err
		}
		all := append(slices.Clip(ch.Add), ch.Remove...)
		if ch.Replace != nil && *ch.Replace != nil {
			ids, err := scimUserIDs(ctx, tx, *ch.Replace)
			if err != nil {
				return nil, err
			}
			ch.Replace = &ids
			all = append(all, ids...)
		}
		all = uniqueIDs(all)
		slices.Sort(all)
		return all, nil
	}
	ids, err := resolve()
	for attempt := 0; err == nil && len(ids) > 0; attempt++ {
		if _, err = tx.Exec(ctx, "SELECT FROM users WHERE id = ANY($1) ORDER BY id FOR KEY SHARE", ids); err != nil {
			break
		}
		// Each statement sees what committed before it began: a user merged away while this waited resolves to
		// the user they were merged into now. Ids of no user (refused later) resolve to themselves.
		var again []int64
		if again, err = resolve(); err != nil || slices.Equal(again, ids) {
			break
		}
		if attempt == 4 {
			return fmt.Errorf("scim members: still being merged after %d attempts", attempt+1)
		}
		ids = again
	}
	return err
}

// setSCIMMembers applies ch's member changes to group id. The caller holds lockSCIMMembers(ch).
func setSCIMMembers(ctx context.Context, tx pgx.Tx, sc SCIMScope, id int64, ch SCIMGroupChange) error {
	src := sc.membership()
	add := ch.Add
	if ch.Replace != nil {
		keep := *ch.Replace
		if keep == nil {
			keep = []int64{} // not NULL, which would keep everyone
		}
		if err := removeSource(ctx, tx, "group_id", id, src, "AND NOT (user_id = ANY($3))", keep); err != nil {
			return err
		}
		add = uniqueIDs(append(slices.Clip(add), *ch.Replace...))
	}
	if len(ch.Remove) > 0 {
		if err := removeSource(ctx, tx, "group_id", id, src, "AND user_id = ANY($3)", ch.Remove); err != nil {
			return err
		}
	}
	if err := checkSCIMMembers(ctx, tx, sc, add); err != nil {
		return err
	}
	if len(add) > 0 {
		if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id, sources)
			SELECT $1, x, ARRAY[$3::text] FROM unnest($2::bigint[]) x
			ON CONFLICT (group_id, user_id) DO UPDATE SET sources = `+addSource("$3"), id, add, src); err != nil {
			return err
		}
	}
	return nil
}

// SCIMUpdateGroup serves a SCIM PUT or PATCH of a group linked to the provider. A new displayName renames a group
// the SCIM client created (its name and description follow it); a group an admin linked keeps its name.
func (s *Store) SCIMUpdateGroup(ctx context.Context, sc SCIMScope, id int64, ch SCIMGroupChange) (*SCIMGroup, error) {
	if ch.DisplayName != nil {
		if err := validSCIMDisplayName(*ch.DisplayName); err != nil {
			return nil, scimInvalid("%s", strings.TrimPrefix(err.Error(), ErrInvalid.Error()+": "))
		}
	}
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		// The members first, then the group, as a merge locks them. The group is locked FOR NO KEY UPDATE, which a
		// merge's move of memberships into it (the foreign key's KEY SHARE) does not wait for; and its members are
		// written before its key columns (scim_display_name, name), whose update would block that move.
		if err := lockSCIMMembers(ctx, tx, &ch); err != nil {
			return err
		}
		var (
			created bool
			display string
		)
		err := tx.QueryRow(ctx, `SELECT scim_created, scim_display_name FROM groups WHERE id = $1 AND scim_provider = $2
			FOR NO KEY UPDATE`, id, sc.Provider).Scan(&created, &display)
		if errors.Is(err, pgx.ErrNoRows) {
			return errSCIMNotFound
		}
		if err != nil {
			return err
		}
		if err := setSCIMMembers(ctx, tx, sc, id, ch); err != nil {
			return err
		}
		if d := ch.DisplayName; d != nil && *d != display {
			_, err := tx.Exec(ctx, "UPDATE groups SET scim_display_name = $2, updated_at = now() WHERE id = $1", id, *d)
			if isUniqueViolation(err) {
				return scimConflict("another group of this provider is named %q", *d)
			}
			if err != nil {
				return err
			}
			if created && groupNameFor(*d) != groupNameFor(display) {
				_, err := nameSCIMGroup(ctx, tx, sc.Provider, *d, func(tx pgx.Tx, name string) error {
					_, err := tx.Exec(ctx, "UPDATE groups SET name = $2, description = $3 WHERE id = $1", id, name, *d)
					return err
				})
				if isUniqueViolation(err) {
					return scimConflict("the group names %s and %s are both taken", groupNameFor(*d),
						suffixedGroupName(groupNameFor(*d), sc.Provider, *d))
				}
				if err != nil {
					return err
				}
			} else if created {
				if _, err := tx.Exec(ctx, "UPDATE groups SET description = $2 WHERE id = $1", id, *d); err != nil {
					return err
				}
			}
		}
		if ch.ExternalID != nil {
			if _, err := tx.Exec(ctx, "UPDATE groups SET scim_external_id = nullif($2, '') WHERE id = $1", id, *ch.ExternalID); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.SCIMGetGroup(ctx, sc, id, true)
}

// SCIMDeleteGroup serves a SCIM DELETE of a group linked to the provider. A group the SCIM client created is
// deleted, with its permission grants. A group an admin linked, or one that owns service accounts (whose keys
// would otherwise lose their managers), is unlinked instead: the SCIM client's members leave it and the group
// stays. It reports the group's name and whether it was deleted.
func (s *Store) SCIMDeleteGroup(ctx context.Context, sc SCIMScope, id int64) (string, bool, error) {
	var (
		name    string
		deleted bool
	)
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		var created, owns bool
		err := tx.QueryRow(ctx, `SELECT name, scim_created, EXISTS (SELECT 1 FROM users WHERE owner_group_id = g.id)
			FROM groups g WHERE id = $1 AND scim_provider = $2 FOR UPDATE`, id, sc.Provider).Scan(&name, &created, &owns)
		if errors.Is(err, pgx.ErrNoRows) {
			return errSCIMNotFound
		}
		if err != nil {
			return err
		}
		if created && !owns {
			if _, err := tx.Exec(ctx, "DELETE FROM groups WHERE id = $1", id); err != nil {
				return err
			}
			deleted = true
		} else if err := unlinkGroup(ctx, tx, id, sc.Provider); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
	return name, deleted, err
}

//nolint:gosec // G101: a WHERE clause, not credentials.
const scimGroupWhere = " WHERE g.scim_provider = $1 "

// SCIMGetGroup returns a group linked to the provider by id, with the SCIM client's members if members is set.
func (s *Store) SCIMGetGroup(ctx context.Context, sc SCIMScope, id int64, members bool) (*SCIMGroup, error) {
	g, err := scanGroup(s.pool.QueryRow(ctx, "SELECT "+groupColumns+" FROM groups g"+scimGroupWhere+"AND g.id = $2", sc.Provider, id))
	if errors.Is(err, ErrNotFound) {
		return nil, errSCIMNotFound
	}
	if err != nil {
		return nil, err
	}
	out := &SCIMGroup{Group: g}
	if members {
		if out.Members, err = s.scimMembers(ctx, sc, id); err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (s *Store) scimMembers(ctx context.Context, sc SCIMScope, id int64) ([]SCIMMember, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.id, coalesce(u.scim_user_name, u.username) FROM group_members m
		JOIN users u ON u.id = m.user_id WHERE m.group_id = $1 AND $2 = ANY(m.sources) ORDER BY u.id`, id, sc.membership())
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (SCIMMember, error) {
		var m SCIMMember
		err := row.Scan(&m.ID, &m.UserName)
		return m, err
	})
}

var scimGroupAttrs = map[string]string{"displayname": "lower(g.scim_display_name)!", "externalid": "g.scim_external_id",
	"id": "g.id#"}

// SCIMListGroups returns the groups linked to the provider matching conds, by id, from the 1-based start, at most
// count, and how many match in all; with members, each with the SCIM client's members.
func (s *Store) SCIMListGroups(ctx context.Context, sc SCIMScope, conds []SCIMCond, start, count int, members bool) ([]*SCIMGroup, int, error) {
	where, args, err := scimFilterSQL(conds, scimGroupAttrs, 2)
	if err != nil {
		return nil, 0, err
	}
	args = append([]any{sc.Provider}, args...)
	var total int
	if err := s.pool.QueryRow(ctx, "SELECT count(*) FROM groups g"+scimGroupWhere+where, args...).Scan(&total); err != nil {
		return nil, 0, err
	}
	out := []*SCIMGroup{}
	if count == 0 {
		return out, total, nil
	}
	rows, err := s.pool.Query(ctx, "SELECT "+groupColumns+" FROM groups g"+scimGroupWhere+where+
		fmt.Sprintf(" ORDER BY g.id OFFSET %d LIMIT %d", start-1, count), args...)
	if err != nil {
		return nil, 0, err
	}
	for rows.Next() {
		g, err := scanGroup(rows)
		if err != nil {
			rows.Close()
			return nil, 0, err
		}
		out = append(out, &SCIMGroup{Group: g})
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, 0, err
	}
	if members {
		for _, g := range out {
			if g.Members, err = s.scimMembers(ctx, sc, g.Group.ID); err != nil {
				return nil, 0, err
			}
		}
	}
	return out, total, nil
}
