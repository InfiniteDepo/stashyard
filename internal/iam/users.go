// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
	"golang.org/x/crypto/bcrypt"

	"github.com/infinitedepo/stashyard/internal/cache"
	"github.com/infinitedepo/stashyard/internal/notify"
)

// Topic is the notification topic for changes that affect authorization decisions.
const Topic = "iam"

// Login lockout: after maxFailedLogins failures in a row, password logins are refused for lockoutPeriod.
const (
	maxFailedLogins = 10
	lockoutPeriod   = 15 * time.Minute
)

// Store reads and writes identities and access rules.
type Store struct {
	pool   *pgxpool.Pool
	policy *cache.Cache[*Policy]
	// policyMu and policyGen keep a snapshot loaded before an invalidation from being cached after it.
	policyMu  sync.Mutex
	policyGen uint64
	// userDisabled runs in the transaction that disables a user (webhooks).
	userDisabled func(ctx context.Context, tx pgx.Tx, username string) error
	// audit records, in the transaction of the change, what the system did on its own (not at a request's behest).
	audit func(ctx context.Context, tx pgx.Tx, action, target string, details map[string]any) error
}

// OnAudit sets f to record, in the transaction that makes it, a change the store makes on its own: a SCIM user merged
// into an existing account at sign-in, an API key revoked by a job. Call it before serving.
func (s *Store) OnAudit(f func(ctx context.Context, tx pgx.Tx, action, target string, details map[string]any) error) {
	s.audit = f
}

func (s *Store) record(ctx context.Context, tx pgx.Tx, action, target string, details map[string]any) error {
	if s.audit == nil {
		return nil
	}
	return s.audit(ctx, tx, action, target, details)
}

// OnUserDisabled sets f to run in the transaction that disables an enabled user, so what it writes commits or
// rolls back with the change (the webhook outbox). Call it before serving.
func (s *Store) OnUserDisabled(f func(ctx context.Context, tx pgx.Tx, username string) error) {
	s.userDisabled = f
}

// NewStore returns a Store. If bus is non-nil, cached permission data is dropped on changes made on any node.
func NewStore(pool *pgxpool.Pool, bus *notify.Bus) *Store {
	s := &Store{pool: pool, policy: cache.New[*Policy](30 * time.Second)}
	if bus != nil {
		bus.Subscribe(Topic, func(string) { s.clearPolicy() })
		bus.OnReset(s.clearPolicy)
	}
	return s
}

// clearPolicy drops the cached permission snapshot and any load already in flight.
func (s *Store) clearPolicy() {
	s.policyMu.Lock()
	defer s.policyMu.Unlock()
	s.policyGen++
	s.policy.Clear()
}

// Pool returns the database pool.
func (s *Store) Pool() *pgxpool.Pool { return s.pool }

// changed invalidates cached permission data on every node once tx commits.
func (s *Store) changed(ctx context.Context, tx pgx.Tx) error {
	s.clearPolicy()
	return notify.Publish(ctx, tx, Topic, "")
}

// NewUser is the input to CreateUser.
type NewUser struct {
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Password    string `json:"password"`
	Admin       bool   `json:"admin"`
	// Kind is "user" (default) or "service". Service accounts have no password and need OwnerGroup.
	Kind       string `json:"kind"`
	OwnerGroup string `json:"ownerGroup"`
}

// CheckPasswordPolicy enforces the local password rules: 12 to 72 bytes (bcrypt's limit).
func CheckPasswordPolicy(pw string) error {
	if utf8.RuneCountInString(pw) < 12 || len(pw) > 72 {
		return invalid("passwords must be at least 12 characters and at most 72 bytes")
	}
	return nil
}

func hashPassword(pw string) (string, error) {
	if err := CheckPasswordPolicy(pw); err != nil {
		return "", err
	}
	h, err := bcrypt.GenerateFromPassword([]byte(pw), bcrypt.DefaultCost)
	return string(h), err
}

// dummyHash is compared against when a user does not exist, so timing does not reveal valid usernames.
var dummyHash, _ = bcrypt.GenerateFromPassword([]byte("stashyard-dummy-password"), bcrypt.DefaultCost)

func validateProfile(username, display, email string) error {
	if !usernameRE.MatchString(username) {
		return invalid("username %q must be 1-256 characters of a-z, 0-9, '.', '_', '@', '+' and '-', starting with a letter or digit", username)
	}
	if len(display) > 256 || len(email) > 256 || strings.ContainsAny(display+email, "\r\n\x00") {
		return invalid("displayName and email must be single lines of at most 256 bytes")
	}
	return nil
}

// CreateUser creates a local user or a service account.
func (s *Store) CreateUser(ctx context.Context, in NewUser) (*User, error) {
	in.Username = strings.ToLower(in.Username)
	if err := validateProfile(in.Username, in.DisplayName, in.Email); err != nil {
		return nil, err
	}
	if in.Kind == "" {
		in.Kind = KindUser
	}
	var hash *string
	var owner *int64
	switch in.Kind {
	case KindUser:
		if in.OwnerGroup != "" {
			return nil, invalid("only service accounts have an ownerGroup")
		}
		if in.Password != "" {
			h, err := hashPassword(in.Password)
			if err != nil {
				return nil, err
			}
			hash = &h
		}
	case KindService:
		if in.Password != "" || in.Admin {
			return nil, invalid("service accounts have no password and cannot be admins; give them API keys and permissions")
		}
		if in.OwnerGroup == "" {
			return nil, invalid("service accounts need an ownerGroup")
		}
		var id int64
		if err := s.pool.QueryRow(ctx, "SELECT id FROM groups WHERE name = $1", in.OwnerGroup).Scan(&id); err != nil {
			if errors.Is(err, pgx.ErrNoRows) {
				return nil, invalid("group %q does not exist", in.OwnerGroup)
			}
			return nil, err
		}
		owner = &id
	default:
		return nil, invalid("kind must be user or service")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO users (username, display_name, email, kind, password_hash, admin, owner_group_id)
		VALUES ($1, $2, $3, $4, $5, $6, $7)`, in.Username, in.DisplayName, in.Email, in.Kind, hash, in.Admin, owner)
	if isUniqueViolation(err) {
		return nil, fmt.Errorf("user %s %w", in.Username, ErrExists)
	}
	if err != nil {
		return nil, err
	}
	return s.GetUser(ctx, in.Username)
}

const userColumns = `u.id, u.username, u.display_name, u.email, u.kind, u.source, coalesce(u.external_id, ''),
	coalesce(u.password_hash, ''), u.admin, u.disabled, u.owner_group_id, coalesce(og.name, ''), u.last_login_at,
	u.idp_confirmed_at, u.idp_rejected_at, u.created_at, u.updated_at,
	coalesce((SELECT array_agg(g.name ORDER BY g.name) FROM group_members m JOIN groups g ON g.id = m.group_id
		WHERE m.user_id = u.id), '{}'),
	u.scim_provider, coalesce(u.scim_user_name, ''), coalesce(u.scim_external_id, ''), u.scim_disabled_at,
	u.scim_deleted_at, coalesce(u.idp_user_name, ''), u.scim_inactive_requested_at`

const userFrom = ` FROM users u LEFT JOIN groups og ON og.id = u.owner_group_id `

func scanUser(row pgx.Row) (*User, error) {
	var (
		u            User
		scimProvider *string
		sc           UserSCIM
	)
	err := row.Scan(&u.ID, &u.Username, &u.DisplayName, &u.Email, &u.Kind, &u.Source, &u.Subject,
		&u.passwordHash, &u.Admin, &u.Disabled, &u.ownerGroupID, &u.OwnerGroup, &u.LastLoginAt, &u.IdPConfirmedAt,
		&u.IdPRejectedAt, &u.CreatedAt,
		&u.UpdatedAt, &u.Groups, &scimProvider, &sc.UserName, &sc.ExternalID, &sc.DisabledAt, &sc.DeletedAt,
		&u.idpUserName, &sc.InactiveRequestedAt)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, fmt.Errorf("user %w", ErrNotFound)
	}
	if err != nil {
		return nil, err
	}
	u.PasswordSet = u.passwordHash != ""
	if scimProvider != nil {
		sc.Provider = *scimProvider
		u.SCIM = &sc
	}
	return &u, nil
}

// GetUser returns a user by username.
func (s *Store) GetUser(ctx context.Context, username string) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, "SELECT "+userColumns+userFrom+"WHERE u.username = $1", strings.ToLower(username)))
}

// LoginState returns a user by id, and whether password sign-in is locked for them after failed attempts. The
// authentication service uses it to re-check a remembered password check.
func (s *Store) LoginState(ctx context.Context, id int64) (*User, bool, error) {
	var locked bool
	u, err := scanUser(extraColumns{s.pool.QueryRow(ctx, "SELECT "+userColumns+
		", coalesce(u.locked_until > now(), false)"+userFrom+"WHERE u.id = $1", id), []any{&locked}})
	return u, locked, err
}

// extraColumns scans the columns after a user's into extra.
type extraColumns struct {
	pgx.Row
	extra []any
}

func (r extraColumns) Scan(dest ...any) error { return r.Row.Scan(append(dest, r.extra...)...) }

// CredentialVersion changes whenever the user's password does: a digest of the password hash (empty for users
// without a local password). It reveals nothing about the password.
func (u *User) CredentialVersion() string {
	if u.passwordHash == "" {
		return ""
	}
	sum := sha256.Sum256([]byte(u.passwordHash))
	return hex.EncodeToString(sum[:8])
}

// GetUserByID returns a user by id.
func (s *Store) GetUserByID(ctx context.Context, id int64) (*User, error) {
	return scanUser(s.pool.QueryRow(ctx, "SELECT "+userColumns+userFrom+"WHERE u.id = $1", id))
}

// ListUsers returns every user and service account, by username.
func (s *Store) ListUsers(ctx context.Context) ([]*User, error) {
	rows, err := s.pool.Query(ctx, "SELECT "+userColumns+userFrom+"ORDER BY u.username")
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*User{}
	for rows.Next() {
		u, err := scanUser(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, u)
	}
	return out, rows.Err()
}

// ServiceAccountsOwnedBy returns the names of the service accounts whose owner group is one of groups, or of every
// service account if all is set, by name. Members of a service account's owner group manage its API keys.
func (s *Store) ServiceAccountsOwnedBy(ctx context.Context, groups []string, all bool) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT u.username`+userFrom+`WHERE u.kind = $1 AND ($2 OR og.name = ANY($3))
		ORDER BY u.username`, KindService, all, groups)
	if err != nil {
		return nil, err
	}
	names, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if names == nil {
		names = []string{}
	}
	return names, err
}

// CountAdmins returns the number of enabled admin users.
func (s *Store) CountAdmins(ctx context.Context) (int, error) {
	var n int
	err := s.pool.QueryRow(ctx, "SELECT count(*) FROM users WHERE admin AND NOT disabled").Scan(&n)
	return n, err
}

// UserPatch changes some fields of a user; nil fields are kept.
type UserPatch struct {
	DisplayName *string `json:"displayName"`
	Email       *string `json:"email"`
	Admin       *bool   `json:"admin"`
	Disabled    *bool   `json:"disabled"`
}

// UpdateUser applies p. Disabling a user also ends their sessions; their API keys stop working at once because
// every request checks the owner. Enabling a user SCIM disabled or deleted also enables the keys SCIM disabled with
// them (those not revoked yet) and clears the SCIM marks; configuration as code checks those marks first and never
// does this (declarative.Applier).
//
// A change that would leave no enabled admin (disabling or demoting the last one) is refused: only the bootstrap token
// could repair that. Such changes run under the last-admin lock, as SCIM's disables do, so two of them at once (from
// here or SCIM) cannot both pass.
func (s *Store) UpdateUser(ctx context.Context, username string, p UserPatch) (*User, error) {
	u, _, err := s.UpdateUserWithWarnings(ctx, username, p)
	return u, err
}

// UpdateUserWithWarnings is UpdateUser, also returning what the caller should be told about the result: an enable
// that SCIM's pending inactive request turned into SCIM's disable, say.
func (s *Store) UpdateUserWithWarnings(ctx context.Context, username string, p UserPatch) (*User, []string, error) {
	var warnings []string
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		warnings = nil
		if p.Disabled != nil || (p.Admin != nil && !*p.Admin) {
			if err := lockLastAdmin(ctx, tx); err != nil {
				return err
			}
		}
		// The patch applies to the row as it is under its lock, so a change made meanwhile (a SCIM disable, say) is
		// not written back over; and only a change from enabled to disabled is announced.
		var (
			u           User
			wasDisabled bool
		)
		err := tx.QueryRow(ctx, `SELECT id, username, kind, display_name, email, admin, disabled FROM users
			WHERE username = $1 FOR UPDATE`, strings.ToLower(username)).
			Scan(&u.ID, &u.Username, &u.Kind, &u.DisplayName, &u.Email, &u.Admin, &wasDisabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		u.Disabled = wasDisabled
		wasAdmin := u.Admin
		if p.DisplayName != nil {
			u.DisplayName = *p.DisplayName
		}
		if p.Email != nil {
			u.Email = *p.Email
		}
		if p.Admin != nil {
			if *p.Admin && u.Kind == KindService {
				return invalid("service accounts cannot be admins")
			}
			u.Admin = *p.Admin
		}
		if p.Disabled != nil {
			u.Disabled = *p.Disabled
		}
		if err := validateProfile(u.Username, u.DisplayName, u.Email); err != nil {
			return err
		}
		if wasAdmin && !wasDisabled && (!u.Admin || u.Disabled) {
			if others, err := otherEnabledAdmins(ctx, tx, u.ID); err != nil {
				return err
			} else if others == 0 {
				return fmt.Errorf("%w: %s is the last enabled admin", ErrInvalid, u.Username)
			}
		}
		if _, err := tx.Exec(ctx, `UPDATE users SET display_name = $2, email = $3, admin = $4, disabled = $5,
			updated_at = now() WHERE id = $1`, u.ID, u.DisplayName, u.Email, u.Admin, u.Disabled); err != nil {
			return err
		}
		if u.Disabled && !wasDisabled && s.userDisabled != nil {
			if err := s.userDisabled(ctx, tx, u.Username); err != nil {
				return err
			}
		}
		if !u.Disabled && wasDisabled {
			var requested bool
			if err := tx.QueryRow(ctx, "SELECT scim_inactive_requested_at IS NOT NULL FROM users WHERE id = $1", u.ID).
				Scan(&requested); err != nil {
				return err
			}
			others := 1
			if requested && u.Admin {
				var err error
				if others, err = otherEnabledAdmins(ctx, tx, u.ID); err != nil {
					return err
				}
			}
			switch {
			case requested && others == 0:
				// The only enabled admin (the bootstrap token enabling them to recover, say): the enable stands, as
				// SCIM's own disable of them would be refused.
				if _, err := tx.Exec(ctx, "UPDATE users SET scim_inactive_requested_at = NULL WHERE id = $1", u.ID); err != nil {
					return err
				}
				if err := enableSCIMDisabled(ctx, tx, u.ID); err != nil {
					return err
				}
				warnings = append(warnings, fmt.Sprintf("the identity provider has deactivated %s, but they are the only "+
					"enabled admin, so they are enabled", u.Username))
				if err := s.record(ctx, tx, "scim.user.inactive-overridden", u.Username, map[string]any{
					"reason": "SCIM set active=false while an admin had the user disabled; they are the last enabled admin"}); err != nil {
					return err
				}
			case requested:
				// SCIM asked for the user to be inactive while the admin had them disabled: that applies now. The user
				// stays disabled, as by SCIM, until SCIM sets active=true, or an admin enables them again.
				u.Disabled = true
				if err := applySCIMInactive(ctx, tx, u.ID); err != nil {
					return err
				}
				warnings = append(warnings, fmt.Sprintf("the identity provider has deactivated %s (SCIM active=false), "+
					"so they stay disabled, now by the identity provider; enable them again to override it", u.Username))
				if err := s.record(ctx, tx, "scim.user.inactive-applied", u.Username, map[string]any{
					"reason": "SCIM set active=false while an admin had the user disabled; enabling them applied it"}); err != nil {
					return err
				}
			default:
				if err := enableSCIMDisabled(ctx, tx, u.ID); err != nil {
					return err
				}
			}
		}
		if u.Disabled {
			if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", u.ID); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, nil, err
	}
	u, err := s.GetUser(ctx, username)
	return u, warnings, err
}

// SetPassword sets a local user's password and ends their sessions. With revokeKeys it also revokes every API key
// they own, in the same transaction, and returns how many: a password is reset or changed when it may be known to
// someone else, who may have made keys with it, and those would outlive the old password. The keys stop working on
// every node at once.
func (s *Store) SetPassword(ctx context.Context, username, pw string, revokeKeys bool) (keysRevoked int64, err error) {
	u, err := s.GetUser(ctx, username)
	if err != nil {
		return 0, err
	}
	if u.Source != SourceLocal || u.Kind != KindUser {
		return 0, invalid("only local users have passwords")
	}
	h, err := hashPassword(pw)
	if err != nil {
		return 0, err
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `UPDATE users SET password_hash = $2, failed_logins = 0, locked_until = NULL,
			updated_at = now() WHERE id = $1`, u.ID, h); err != nil {
			return err
		}
		if _, err := tx.Exec(ctx, "DELETE FROM sessions WHERE user_id = $1", u.ID); err != nil {
			return err
		}
		// Every node forgets the passwords it remembered (auth's credential cache).
		if err := notify.Publish(ctx, tx, Topic, ""); err != nil {
			return err
		}
		if !revokeKeys {
			return nil
		}
		tag, err := tx.Exec(ctx, "DELETE FROM tokens WHERE user_id = $1", u.ID)
		keysRevoked = tag.RowsAffected()
		return err
	})
	return keysRevoked, err
}

// DeleteUser removes a user with their tokens, sessions, memberships and grants.
func (s *Store) DeleteUser(ctx context.Context, username string) error {
	return pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockLastAdmin(ctx, tx); err != nil {
			return err
		}
		var (
			id              int64
			admin, disabled bool
		)
		err := tx.QueryRow(ctx, "SELECT id, admin, disabled FROM users WHERE username = $1 FOR UPDATE", strings.ToLower(username)).
			Scan(&id, &admin, &disabled)
		if errors.Is(err, pgx.ErrNoRows) {
			return fmt.Errorf("user %w", ErrNotFound)
		}
		if err != nil {
			return err
		}
		if admin && !disabled {
			if others, err := otherEnabledAdmins(ctx, tx, id); err != nil {
				return err
			} else if others == 0 {
				return fmt.Errorf("%w: %s is the last enabled admin", ErrInvalid, strings.ToLower(username))
			}
		}
		if _, err := tx.Exec(ctx, "DELETE FROM users WHERE id = $1", id); err != nil {
			return err
		}
		return s.changed(ctx, tx)
	})
}

// CheckPassword verifies a local user's password, with lockout after repeated failures.
func (s *Store) CheckPassword(ctx context.Context, username, pw string) (*User, error) {
	u, err := s.GetUser(ctx, username)
	if errors.Is(err, ErrNotFound) || (err == nil && u.passwordHash == "") {
		_ = bcrypt.CompareHashAndPassword(dummyHash, []byte(pw))
		return nil, ErrBadPassword
	}
	if err != nil {
		return nil, err
	}
	// Reserve the attempt before checking the password, atomically, so concurrent guesses cannot all slip in before
	// the lock is set. An expired lock starts a new count. The attempt that reaches the limit sets the lock; a
	// correct password clears it again below.
	var attempts int
	err = s.pool.QueryRow(ctx, `UPDATE users
		SET failed_logins = CASE WHEN locked_until IS NOT NULL THEN 1 ELSE failed_logins + 1 END,
			locked_until = CASE WHEN (CASE WHEN locked_until IS NOT NULL THEN 1 ELSE failed_logins + 1 END) >= $2
				THEN now() + make_interval(secs => $3) END
		WHERE id = $1 AND (locked_until IS NULL OR locked_until <= now())
		RETURNING failed_logins`, u.ID, maxFailedLogins, lockoutPeriod.Seconds()).Scan(&attempts)
	if errors.Is(err, pgx.ErrNoRows) {
		return nil, ErrLocked
	}
	if err != nil {
		return nil, err
	}
	if bcrypt.CompareHashAndPassword([]byte(u.passwordHash), []byte(pw)) != nil {
		return nil, ErrBadPassword
	}
	if _, err := s.pool.Exec(ctx, "UPDATE users SET failed_logins = 0, locked_until = NULL WHERE id = $1", u.ID); err != nil {
		return nil, err
	}
	return u, nil
}

// RecordLogin sets the user's last login time.
func (s *Store) RecordLogin(ctx context.Context, userID int64) error {
	_, err := s.pool.Exec(ctx, "UPDATE users SET last_login_at = now() WHERE id = $1", userID)
	return err
}

// ExternalIdentity is a user as an identity provider describes it at login.
type ExternalIdentity struct {
	// Source is "oidc:<provider>", "saml:<provider>" or "ldap".
	Source      string
	ExternalID  string
	Username    string
	DisplayName string
	Email       string
	// Groups are the group names or ids from the provider's claims.
	Groups []string
	// UserNameKey is the name SCIM provisioning knows the user by: the SAML name id (or scimUserNameAttribute), or
	// the claim the OIDC provider's scimUserNameClaim names, if set. Compared lowercased. Empty: SCIM users are not
	// found by name.
	UserNameKey string
	// SubjectIDs are the identity's immutable ids that SCIM's externalId may hold: the OIDC sub and oid (Entra's
	// object id) claims, the SAML NameID. Compared exactly.
	SubjectIDs []string
}

// ValidSource reports whether s names where users come from: local, ldap, oidc:<provider>, saml:<provider> or
// github:<provider>.
func ValidSource(s string) bool {
	if s == SourceLocal || s == "ldap" {
		return true
	}
	kind, provider, ok := strings.Cut(s, ":")
	return ok && (kind == "oidc" || kind == "saml" || kind == "github") && provider != ""
}

// CreateExternalUser creates an SSO or LDAP user before their first sign-in here, as configuration as code restores
// them on another server; that sign-in finds the user by source and external id. Unlike UpsertExternalUser it never
// changes an existing user.
func (s *Store) CreateExternalUser(ctx context.Context, id ExternalIdentity) (*User, error) {
	if id.Source == SourceLocal || !ValidSource(id.Source) || id.ExternalID == "" {
		return nil, invalid("external users need a source (ldap, oidc:<provider>, saml:<provider> or github:<provider>) and an externalId")
	}
	id.Username = strings.ToLower(id.Username)
	if err := validateProfile(id.Username, id.DisplayName, id.Email); err != nil {
		return nil, err
	}
	if len(id.ExternalID) > 1024 {
		return nil, invalid("externalId is longer than 1024 bytes")
	}
	_, err := s.pool.Exec(ctx, `INSERT INTO users (username, display_name, email, source, external_id)
		VALUES ($1, $2, $3, $4, $5)`, id.Username, id.DisplayName, id.Email, id.Source, id.ExternalID)
	if isUniqueViolation(err) {
		return nil, fmt.Errorf("user %s %w, or another user has the same source and externalId", id.Username, ErrExists)
	}
	if err != nil {
		return nil, err
	}
	return s.GetUser(ctx, id.Username)
}

// UpsertExternalUser finds or creates the user for an SSO identity, refreshes their profile, and replaces their
// SSO group memberships with the groups whose external names match the identity's groups. A user is found by source
// and external id; failing that, a user SCIM created for this provider, who has no external id until this first
// sign-in, is found by an externalId among id.SubjectIDs or else by id.UserNameKey, and bound to the external id.
func (s *Store) UpsertExternalUser(ctx context.Context, id ExternalIdentity) (*User, error) {
	if id.Source == "" || id.Source == SourceLocal || id.ExternalID == "" {
		return nil, invalid("external identities need a source and an id")
	}
	id.Username = strings.ToLower(id.Username)
	id.UserNameKey = strings.ToLower(id.UserNameKey)
	if err := validateProfile(id.Username, id.DisplayName, id.Email); err != nil {
		return nil, err
	}
	var userID int64
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if err := lockSCIMMatch(ctx, tx, id.Source, append([]string{id.UserNameKey}, id.SubjectIDs...)...); err != nil {
			return err
		}
		var managed bool
		err := tx.QueryRow(ctx, `UPDATE users SET display_name = $3, email = $4, updated_at = now(),
			idp_confirmed_at = now(), idp_rejected_at = NULL
			WHERE source = $1 AND external_id = $2 RETURNING id, scim_provider IS NOT NULL`,
			id.Source, id.ExternalID, id.DisplayName, id.Email).Scan(&userID, &managed)
		if err == nil && !managed {
			err = s.mergeProvisioned(ctx, tx, userID, id)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			userID, err = bindProvisioned(ctx, tx, id)
		}
		if errors.Is(err, pgx.ErrNoRows) {
			err = pgx.BeginFunc(ctx, tx, func(tx pgx.Tx) error {
				return tx.QueryRow(ctx, `INSERT INTO users (username, display_name, email, source, external_id, idp_confirmed_at)
					VALUES ($1, $2, $3, $4, $5, now()) RETURNING id`, id.Username, id.DisplayName, id.Email, id.Source,
					id.ExternalID).Scan(&userID)
			})
			if isUniqueViolation(err) {
				var unbound bool
				if err := tx.QueryRow(ctx, `SELECT EXISTS (SELECT 1 FROM users WHERE username = $1 AND source = $2
					AND external_id IS NULL AND scim_provider IS NOT NULL)`, id.Username, id.Source).Scan(&unbound); err != nil {
					return err
				}
				if unbound {
					// The error reaches the log and the audit log, not the user.
					return invalid("username %q belongs to a user SCIM provisioned for this provider, who has not "+
						"signed in yet, but this sign-in matched neither their externalId (none of the sign-in's ids "+
						"%q) nor their userName: map the provider's externalId to an id its sign-ins carry (in Entra "+
						"ID, objectId), or set scimUserNameClaim (docs/how-to/scim.md)", id.Username, nonEmpty(id.SubjectIDs))
				}
				return invalid("username %q is already taken by another account", id.Username)
			}
		}
		if err != nil {
			return err
		}
		// SCIM finds the user by these ids from now on, without waiting for the next sign-in.
		if _, err := tx.Exec(ctx, `UPDATE users SET idp_subject_ids = $2 WHERE id = $1 AND idp_subject_ids <> $2`,
			userID, nonEmpty(id.SubjectIDs)); err != nil {
			return err
		}
		if id.UserNameKey != "" {
			// SCIM later finds the user by this name. A user SCIM manages keeps the name SCIM gave.
			if _, err := tx.Exec(ctx, `UPDATE users SET idp_user_name = $2 WHERE id = $1 AND scim_provider IS NULL
				AND idp_user_name IS DISTINCT FROM $2`, userID, id.UserNameKey); err != nil {
				return err
			}
		}
		if err := removeSource(ctx, tx, "user_id", userID, SourceSSO); err != nil {
			return err
		}
		if groups := id.Groups; len(groups) > 0 {
			if _, err := tx.Exec(ctx, `INSERT INTO group_members (group_id, user_id, sources)
				SELECT id, $1, '{sso}' FROM groups WHERE external_names && $2
				ON CONFLICT (group_id, user_id) DO UPDATE SET sources = `+addSource("$3"), userID, groups, SourceSSO); err != nil {
				return err
			}
		}
		return s.changed(ctx, tx)
	})
	if err != nil {
		return nil, err
	}
	return s.GetUserByID(ctx, userID)
}

// bindProvisioned finds the user SCIM created for the identity's provider, who has not signed in yet: the one whose
// SCIM externalId is one of the identity's immutable SubjectIDs, or, if there is none, the one named
// id.UserNameKey. It gives them the identity's external id, refreshes their profile and returns their id, or
// pgx.ErrNoRows if there is none. Two candidates are refused rather than guessed between.
func bindProvisioned(ctx context.Context, tx pgx.Tx, id ExternalIdentity) (int64, error) {
	const unbound = `SELECT id FROM users WHERE source = $1 AND external_id IS NULL AND scim_provider IS NOT NULL
		AND scim_deleted_at IS NULL AND `
	ids, err := firstIDs(ctx, tx, unbound+"scim_external_id = ANY($2) ORDER BY id LIMIT 2 FOR UPDATE",
		id.Source, nonEmpty(id.SubjectIDs))
	if err == nil && len(ids) == 0 && id.UserNameKey != "" {
		ids, err = firstIDs(ctx, tx, unbound+"idp_user_name = $2 ORDER BY id LIMIT 2 FOR UPDATE", id.Source, id.UserNameKey)
	}
	switch {
	case err != nil:
		return 0, err
	case len(ids) == 0:
		return 0, pgx.ErrNoRows
	case len(ids) > 1:
		return 0, invalid("more than one provisioned user matches this sign-in")
	}
	_, err = tx.Exec(ctx, `UPDATE users SET external_id = $2, updated_at = now(), idp_confirmed_at = now(),
		idp_rejected_at = NULL, display_name = CASE WHEN $3 = '' THEN display_name ELSE $3 END,
		email = CASE WHEN $4 = '' THEN email ELSE $4 END WHERE id = $1`, ids[0], id.ExternalID, id.DisplayName, id.Email)
	return ids[0], err
}

func firstIDs(ctx context.Context, tx pgx.Tx, query string, args ...any) ([]int64, error) {
	rows, err := tx.Query(ctx, query, args...)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[int64])
}

// lockLastAdmin takes, until the end of tx, the lock every change that can disable, demote or delete an enabled admin
// holds while it counts the others (UpdateUser, DeleteUser, SCIM's disables): taken before any row lock.
func lockLastAdmin(ctx context.Context, tx pgx.Tx) error {
	_, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended('scim-last-admin', 0))")
	return err
}

// otherEnabledAdmins counts the enabled admins other than id. The caller holds lockLastAdmin.
func otherEnabledAdmins(ctx context.Context, tx pgx.Tx, id int64) (int, error) {
	var n int
	err := tx.QueryRow(ctx, "SELECT count(*) FROM users WHERE admin AND NOT disabled AND id <> $1", id).Scan(&n)
	return n, err
}

// lockSCIMMatch takes, until the end of tx, a lock on each of the names and ids (lowercased) under which SCIM and
// sign-ins of source find the same person: SCIM's creation of a user and a sign-in that would bind or merge them
// run one after the other, so neither misses the other and creates a second account.
func lockSCIMMatch(ctx context.Context, tx pgx.Tx, source string, keys ...string) error {
	keys = lowerNonEmpty(keys)
	slices.Sort(keys) // one order everywhere: no deadlocks
	for _, k := range slices.Compact(keys) {
		if _, err := tx.Exec(ctx, "SELECT pg_advisory_xact_lock(hashtextextended($1, 0))", "scim-match:"+source+":"+k); err != nil {
			return err
		}
	}
	return nil
}

// mergeProvisioned runs at the sign-in of an existing user (userID) whom SCIM does not manage. If SCIM created,
// for the same person, a second account that has not signed in (SCIM's userName did not match the existing user's
// name, which the provider had not told Stashyard before), that account is found as bindProvisioned would bind
// it and merged into the existing user (mergeSCIMUser).
func (s *Store) mergeProvisioned(ctx context.Context, tx pgx.Tx, userID int64, id ExternalIdentity) error {
	const unbound = `SELECT id FROM users WHERE source = $1 AND kind = 'user' AND external_id IS NULL
		AND scim_provider IS NOT NULL AND scim_deleted_at IS NULL AND `
	ids, err := firstIDs(ctx, tx, unbound+"scim_external_id = ANY($2) ORDER BY id LIMIT 2 FOR UPDATE",
		id.Source, nonEmpty(id.SubjectIDs))
	if err == nil && len(ids) == 0 && id.UserNameKey != "" {
		ids, err = firstIDs(ctx, tx, unbound+"idp_user_name = $2 ORDER BY id LIMIT 2 FOR UPDATE", id.Source, id.UserNameKey)
	}
	if err != nil || len(ids) != 1 {
		return err // none, or two to choose between: leave them to an admin
	}
	return s.mergeSCIMUser(ctx, tx, ids[0], userID)
}

// mergeSCIMUser merges ghost, a user SCIM created who never signed in, into userID, an existing user of the same
// provider whom SCIM does not manage, which then is the one SCIM manages: the ghost's group memberships,
// permission grants and API keys move over, its SCIM id becomes an alias of the user's, its disabled state carries
// over, and it is deleted. Both rows must be locked. The merge is audited. An admin is never merged into, as the
// ghost's SCIM state would then decide over an admin account: that is refused, audited, and the ghost left alone.
func (s *Store) mergeSCIMUser(ctx context.Context, tx pgx.Tx, ghost, userID int64) error {
	_, err := s.mergeSCIMUserInto(ctx, tx, ghost, userID)
	return err
}

// mergeSCIMUserInto is mergeSCIMUser, reporting whether the ghost was merged (it is not into an admin).
func (s *Store) mergeSCIMUserInto(ctx context.Context, tx pgx.Tx, ghost, userID int64) (bool, error) {
	var (
		name, provider, userName string
		externalID, idpUserName  *string
		disabled                 bool
		scimDisabled             *time.Time
		into                     string
		admin                    bool
	)
	if err := tx.QueryRow(ctx, `SELECT username, scim_provider, coalesce(scim_user_name, ''), scim_external_id,
		idp_user_name, disabled, scim_disabled_at FROM users WHERE id = $1`, ghost).
		Scan(&name, &provider, &userName, &externalID, &idpUserName, &disabled, &scimDisabled); err != nil {
		return false, err
	}
	if err := tx.QueryRow(ctx, "SELECT username, admin FROM users WHERE id = $1", userID).Scan(&into, &admin); err != nil {
		return false, err
	}
	details := map[string]any{"provider": provider, "merged": name, "scimId": strconv.FormatInt(ghost, 10),
		"userName": userName}
	if admin {
		details["reason"] = "the account is an admin; an admin must merge or delete the provisioned user"
		return false, s.record(ctx, tx, "scim.user.merge-refused", into, details)
	}
	for _, q := range []string{
		`INSERT INTO group_members (group_id, user_id, sources) SELECT group_id, $2, sources FROM group_members
			WHERE user_id = $1 ON CONFLICT (group_id, user_id) DO UPDATE
			SET sources = ARRAY(SELECT DISTINCT unnest(group_members.sources || excluded.sources) ORDER BY 1)`,
		`INSERT INTO permission_grants (target_id, user_id, actions) SELECT target_id, $2, actions FROM permission_grants
			WHERE user_id = $1 ON CONFLICT (target_id, user_id) WHERE user_id IS NOT NULL DO UPDATE
			SET actions = ARRAY(SELECT DISTINCT unnest(permission_grants.actions || excluded.actions) ORDER BY 1)`,
		"UPDATE tokens SET user_id = $2 WHERE user_id = $1",
		"UPDATE scim_user_aliases SET user_id = $2 WHERE user_id = $1",
		"INSERT INTO scim_user_aliases (old_id, user_id) VALUES ($1, $2)",
		"DELETE FROM users WHERE id = $1 AND id <> $2",
	} {
		if _, err := tx.Exec(ctx, q, ghost, userID); err != nil {
			return false, fmt.Errorf("merge provisioned user %s: %w", name, err)
		}
	}
	if _, err := tx.Exec(ctx, `UPDATE users SET scim_provider = $2, scim_user_name = $3, scim_external_id = $4,
		idp_user_name = $5, updated_at = now() WHERE id = $1`, userID, provider, userName, externalID, idpUserName); err != nil {
		return false, err
	}
	res := &SCIMResult{}
	if disabled {
		// Not an admin, so the disable needs no last-admin lock.
		if err := s.applyActive(ctx, tx, userID, false, res, scimLocks{}); err != nil {
			return false, err
		}
		if scimDisabled == nil { // an admin's disable stays an admin's
			if _, err := tx.Exec(ctx, "UPDATE users SET scim_disabled_at = NULL WHERE id = $1", userID); err != nil {
				return false, err
			}
		}
	}
	details["disabled"] = res.Disabled
	return true, s.record(ctx, tx, "scim.user.merge", into, details)
}

// nonEmpty returns the non-empty values of ids. Subject ids (OIDC sub and oid, SAML NameID) are compared exactly:
// an OIDC sub is case-sensitive.
func nonEmpty(ids []string) []string {
	return slices.DeleteFunc(append([]string{}, ids...), func(v string) bool { return v == "" })
}

// lowerNonEmpty returns the non-empty values of ids, lowercased.
func lowerNonEmpty(ids []string) []string {
	out := make([]string, 0, len(ids))
	for _, v := range ids {
		if v != "" {
			out = append(out, strings.ToLower(v))
		}
	}
	return out
}

func isUniqueViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505"
}

// isUniqueViolationOn reports whether err is a unique violation of the named constraint or index.
func isUniqueViolationOn(err error, constraint string) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23505" && pe.ConstraintName == constraint
}

func isForeignKeyViolation(err error) bool {
	var pe *pgconn.PgError
	return errors.As(err, &pe) && pe.Code == "23503"
}
