// SPDX-License-Identifier: Apache-2.0

// Package iam stores identities and access rules: users and service accounts, groups, permission targets, API
// tokens, portal sessions and keyless CI trust rules (ADR 0011). Request-time decisions live in package auth.
package iam

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"errors"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Errors.
var (
	ErrNotFound    = errors.New("not found")
	ErrExists      = errors.New("already exists")
	ErrInvalid     = errors.New("invalid")
	ErrInUse       = errors.New("in use")
	ErrBadPassword = errors.New("invalid username or password")
	ErrLocked      = errors.New("account temporarily locked after repeated failed logins")
)

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// Action is something a principal may do to a repository.
type Action string

// Actions (requirements §7). Manage implies every other action; every action implies Read.
const (
	Read          Action = "read"
	Annotate      Action = "annotate"
	Deploy        Action = "deploy"
	Delete        Action = "delete"
	Manage        Action = "manage"
	ScanException Action = "scan-exception"
)

// Actions lists every action.
var Actions = []Action{Read, Annotate, Deploy, Delete, Manage, ScanException}

// ValidAction reports whether a is a known action.
func ValidAction(a Action) bool { return slices.Contains(Actions, a) }

// User kinds.
const (
	KindUser    = "user"
	KindService = "service"
)

// SourceLocal is the source of users managed in Stashyard itself.
const SourceLocal = "local"

var (
	// usernameRE allows email addresses with '+' and up to 256 characters, as SCIM userNames and SAML name ids
	// often are.
	usernameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._@+-]{0,255}$`)
	nameRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,127}$`)
	// ProviderNameRE is the rule for identity provider names (OIDC, SAML and GitHub providers).
	ProviderNameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
)

// User is a person or a service account.
type User struct {
	ID          int64  `json:"-"`
	Username    string `json:"username"`
	DisplayName string `json:"displayName"`
	Email       string `json:"email"`
	Kind        string `json:"kind"`
	Source      string `json:"source"`
	Admin       bool   `json:"admin"`
	Disabled    bool   `json:"disabled"`
	PasswordSet bool   `json:"passwordSet"`
	// Subject is the user's id in their identity provider (Source): the OIDC subject, SAML name id or LDAP entry
	// id; empty for local users. Configuration as code uses it to restore an SSO user before their next sign-in.
	Subject     string     `json:"externalId,omitempty"`
	OwnerGroup  string     `json:"ownerGroup,omitempty"`
	Groups      []string   `json:"groups"`
	LastLoginAt *time.Time `json:"lastLoginAt,omitempty"`
	// IdPConfirmedAt is when the identity provider last vouched for an SSO or LDAP user: a sign-in, a refreshed
	// OIDC token or a directory sync. IdPRejectedAt is set when the provider refused to refresh their token.
	IdPConfirmedAt *time.Time `json:"idpConfirmedAt,omitempty"`
	IdPRejectedAt  *time.Time `json:"idpRejectedAt,omitempty"`
	CreatedAt      time.Time  `json:"createdAt"`
	UpdatedAt      time.Time  `json:"updatedAt"`
	// SCIM is set for users an identity provider manages through SCIM provisioning; output only.
	SCIM *UserSCIM `json:"scim,omitempty"`

	passwordHash string
	ownerGroupID *int64
	// idpUserName is the lowercased name a SCIM userName must equal to match this user.
	idpUserName string
}

// UserSCIM is how an identity provider's SCIM client manages a user.
type UserSCIM struct {
	// Provider names the OIDC or SAML provider whose SCIM token manages the user.
	Provider   string `json:"provider"`
	UserName   string `json:"userName"`
	ExternalID string `json:"externalId,omitempty"`
	// DisabledAt is when SCIM set active=false: the user and their API keys are disabled until SCIM or an admin
	// enables them again (configuration as code does not).
	DisabledAt *time.Time `json:"disabledAt,omitempty"`
	// DeletedAt is when SCIM deleted the user: their keys and sessions were revoked and the account kept, disabled.
	DeletedAt *time.Time `json:"deletedAt,omitempty"`
	// InactiveRequestedAt is when SCIM set active=false on the user while an admin had them disabled: an admin who
	// enables them gets them disabled by SCIM instead (with a warning), until SCIM sets active=true or an admin
	// enables them again. The last enabled admin's enable stands.
	InactiveRequestedAt *time.Time `json:"inactiveRequestedAt,omitempty"`
}

// ExternalID is the user's id in their identity provider (Source); empty for local users.
func (u *User) ExternalID() string { return u.Subject }

// Group is a set of users.
type Group struct {
	ID          int64  `json:"-"`
	Name        string `json:"name"`
	Description string `json:"description"`
	// ExternalNames are group names or ids in OIDC/SAML/LDAP claims that map to this group at each login.
	ExternalNames []string `json:"externalNames"`
	// Members are the users added by hand. SSO members (from claims) are listed in SSOMembers and members a SCIM
	// client added in SCIMMembers, both output only. A user may be in more than one list.
	Members     []string `json:"members"`
	SSOMembers  []string `json:"ssoMembers,omitempty"`
	SCIMMembers []string `json:"scimMembers,omitempty"`
	// SCIM links the group to a SCIM group of an identity provider. Setting it (API or configuration as code)
	// maps an existing group to the provider's group of that displayName; leaving it out keeps the link as it is.
	SCIM *GroupSCIM `json:"scim,omitempty"`
	// TokenMaxLifetime overrides the global maximum API key lifetime for members; empty means the global value.
	TokenMaxLifetime *Duration `json:"tokenMaxLifetime,omitempty"`
	// TokenDefaultLifetime overrides the global default lifetime of members' keys created without an expiry;
	// empty means the global value. It is capped at the member's maximum (Store.Lifetimes).
	TokenDefaultLifetime *Duration `json:"tokenDefaultLifetime,omitempty"`
	CreatedAt            time.Time `json:"createdAt"`
	UpdatedAt            time.Time `json:"updatedAt"`
}

// Target is a permission target: repositories, optional paths, build names, and who may do what there.
type Target struct {
	ID   int64  `json:"-"`
	Name string `json:"name"`
	// Repositories are repository names or patterns ("*" for all, "libs-*").
	Repositories []string `json:"repositories"`
	// Paths, if set, limit the target to artifact paths matching one of these patterns.
	Paths []string `json:"paths"`
	// Builds are build names or patterns ("**" for all, "app-*") the grants also apply to (ADR 0022): read, deploy
	// (record, add to, close), annotate (promote), delete and manage. A target may name repositories, builds or both.
	Builds    []string  `json:"builds"`
	Grants    []Grant   `json:"grants"`
	CreatedAt time.Time `json:"createdAt"`
	UpdatedAt time.Time `json:"updatedAt"`
}

// Grant gives a user, a group or every signed-in user actions in a target. Exactly one of User, Group and Everyone
// is set. Everyone never covers anonymous callers.
type Grant struct {
	User     string   `json:"user,omitempty"`
	Group    string   `json:"group,omitempty"`
	Everyone bool     `json:"everyone,omitempty"`
	Actions  []Action `json:"actions"`

	userID, groupID int64
}

// Token is an API key, without its secret.
type Token struct {
	ID           int64      `json:"id"`
	Owner        string     `json:"owner"`
	Name         string     `json:"name"`
	Hint         string     `json:"hint"`
	Repositories []string   `json:"repositories"`
	ReadOnly     bool       `json:"readOnly"`
	Origin       string     `json:"origin"`
	ExpiresAt    *time.Time `json:"expiresAt"`
	CreatedAt    time.Time  `json:"createdAt"`
	LastUsedAt   *time.Time `json:"lastUsedAt,omitempty"`
	LastUsedIP   string     `json:"lastUsedIP,omitempty"`
	// KnownNetworks are the networks (e.g. 192.0.2.0/24) of the key's recent uses, oldest first; a use from any other
	// network is a use pattern change (RecordTokenUse).
	KnownNetworks []string `json:"knownNetworks,omitempty"`
	// DisabledAt is set while the key is disabled because SCIM deactivated its owner; it is refused until the owner
	// is enabled again, and revoked once it has been disabled for auth.scim.revokeDisabledAfter.
	DisabledAt *time.Time `json:"disabledAt,omitempty"`

	userID int64
}

// UserID returns the owner's id.
func (t *Token) UserID() int64 { return t.userID }

// Duration is a time.Duration that encodes as a duration string; it also accepts a "d" suffix for days.
type Duration time.Duration

// MarshalText implements encoding.TextMarshaler.
func (d Duration) MarshalText() ([]byte, error) { return []byte(time.Duration(d).String()), nil }

// UnmarshalText implements encoding.TextUnmarshaler.
func (d *Duration) UnmarshalText(b []byte) error {
	v, err := ParseDuration(string(b))
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// ParseDuration parses a Go duration, or a whole number of days such as "30d" or "365d".
func ParseDuration(s string) (time.Duration, error) {
	if n, ok := strings.CutSuffix(s, "d"); ok {
		var days int
		if _, err := fmt.Sscanf(n, "%d", &days); err != nil || fmt.Sprint(days) != n || days < 0 || days > 100*365 {
			return 0, fmt.Errorf("invalid duration %q", s)
		}
		return time.Duration(days) * 24 * time.Hour, nil
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return 0, fmt.Errorf("invalid duration %q", s)
	}
	return v, nil
}

// Token origins: keys made through the API (by users, for themselves or service accounts) and short-lived keys
// issued to CI jobs by keyless exchange.
const (
	OriginAPI = "api"
	OriginCI  = "ci"
)

// TokenPrefix starts every API key secret, so a credential can be recognised as an API key.
const TokenPrefix = "sy_"

// ReplicationKeyPrefix starts every replication key secret (package replication): a peer site's credential for the
// replication API, refused everywhere else. It differs from TokenPrefix and SCIMTokenPrefix.
const ReplicationKeyPrefix = "syr_"

// NewSecret returns a random secret with prefix and the SHA-256 hash that is stored instead of it.
func NewSecret(prefix string) (secret string, hash []byte) { return newSecret(prefix) }

// newSecret returns a random secret with prefix and the SHA-256 hash that is stored instead of it.
func newSecret(prefix string) (secret string, hash []byte) {
	b := make([]byte, 32)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	secret = prefix + base64.RawURLEncoding.EncodeToString(b)
	return secret, Hash(secret)
}

// Hash returns the stored form of a high-entropy secret.
func Hash(secret string) []byte {
	h := sha256.Sum256([]byte(secret))
	return h[:]
}

// hint is the part of a secret shown in lists to recognise a key.
func hint(secret string) string { return secret[:len(TokenPrefix)+6] + "…" }
