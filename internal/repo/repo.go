// SPDX-License-Identifier: Apache-2.0

// Package repo stores repository definitions: local, remote and virtual repositories of each format.
package repo

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"time"
)

// Kind is local, remote or virtual.
type Kind string

// Repository kinds.
const (
	Local   Kind = "local"
	Remote  Kind = "remote"
	Virtual Kind = "virtual"
)

// Errors.
var (
	ErrNotFound = errors.New("repository not found")
	ErrExists   = errors.New("repository already exists")
	ErrInUse    = errors.New("repository is a member of a virtual repository")
	ErrInvalid  = errors.New("invalid repository")
)

var nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,63}$`)

// Repository is a repository definition. Exactly one of Local, Remote and Virtual is set, matching Kind.
type Repository struct {
	ID          int64  `json:"-"`
	Name        string `json:"name"`
	Format      string `json:"format"`
	Kind        Kind   `json:"kind"`
	Description string `json:"description,omitempty"`
	// AnonymousRead lets callers without credentials read the repository.
	AnonymousRead bool           `json:"anonymousRead"`
	Local         *LocalConfig   `json:"local,omitempty"`
	Remote        *RemoteConfig  `json:"remote,omitempty"`
	Virtual       *VirtualConfig `json:"virtual,omitempty"`
	CreatedAt     time.Time      `json:"createdAt"`
	UpdatedAt     time.Time      `json:"updatedAt"`
}

// LocalConfig configures a hosted repository.
type LocalConfig struct {
	// AllowOverwrite lets an upload replace an existing artifact at the same path.
	AllowOverwrite bool `json:"allowOverwrite"`
	// MaxUploadSize caps a single upload in bytes; 0 means no limit.
	MaxUploadSize int64 `json:"maxUploadSize,omitempty"`
}

// RemoteConfig configures a caching proxy of one upstream.
type RemoteConfig struct {
	// URL is the upstream base URL, e.g. "https://registry.example.org/files".
	URL      string `json:"url"`
	Username string `json:"username,omitempty"`
	// Password is write-only: it is accepted on create and update, stored encrypted, and never returned.
	// On update, omit it to keep the stored password, or send "" to clear it.
	Password *string `json:"password,omitempty"`
	// PasswordSet reports whether a password is stored. It is output only.
	PasswordSet bool `json:"passwordSet"`
	// Offline serves only what is already cached and never contacts the upstream.
	Offline bool `json:"offline"`
	// MetadataTTL is how long mutable upstream metadata is cached before it is re-checked.
	MetadataTTL Duration `json:"metadataTTL,omitempty"`
	// Timeout bounds connecting to the upstream and waiting for its response headers.
	Timeout Duration `json:"timeout,omitempty"`
	// Include and Exclude are path patterns (see internal/pathmatch). A path is fetched only if it matches an
	// Include pattern (or Include is empty) and no Exclude pattern.
	Include []string `json:"include,omitempty"`
	Exclude []string `json:"exclude,omitempty"`

	sealedPassword string
}

// SealedPassword returns the stored, encrypted password ("" if none).
func (r *RemoteConfig) SealedPassword() string { return r.sealedPassword }

// VirtualConfig configures an aggregate over other repositories of the same format.
type VirtualConfig struct {
	// Members are repository names, searched in order.
	Members []string `json:"members"`
	// DefaultDeploy is the local member that uploads to the virtual repository go to; empty means read-only.
	DefaultDeploy string `json:"defaultDeploy,omitempty"`
}

// Duration is a time.Duration that encodes as a Go duration string ("30s", "1h").
type Duration time.Duration

// MarshalJSON implements json.Marshaler.
func (d Duration) MarshalJSON() ([]byte, error) { return json.Marshal(time.Duration(d).String()) }

// UnmarshalJSON implements json.Unmarshaler.
func (d *Duration) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return fmt.Errorf("duration must be a string like \"30s\": %w", err)
	}
	v, err := time.ParseDuration(s)
	if err != nil {
		return err
	}
	*d = Duration(v)
	return nil
}

// Std returns the value as a time.Duration.
func (d Duration) Std() time.Duration { return time.Duration(d) }

func invalid(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrInvalid, fmt.Sprintf(format, args...))
}

// validate checks everything that does not need the database.
func (r *Repository) validate(formatKnown func(string) bool) error {
	if !nameRE.MatchString(r.Name) {
		return invalid("name %q must be 1-64 characters of a-z, 0-9, '.', '_' and '-', starting with a letter or digit", r.Name)
	}
	if formatKnown != nil && !formatKnown(r.Format) {
		return invalid("unknown format %q", r.Format)
	}
	set := 0
	for _, ok := range []bool{r.Local != nil, r.Remote != nil, r.Virtual != nil} {
		if ok {
			set++
		}
	}
	if set > 1 {
		return invalid("set only the configuration block matching kind %q", r.Kind)
	}
	switch r.Kind {
	case Local:
		if r.Local == nil {
			r.Local = &LocalConfig{}
		}
		if r.Local.MaxUploadSize < 0 {
			return invalid("local.maxUploadSize must not be negative")
		}
	case Remote:
		if r.Remote == nil {
			return invalid("remote repositories need a remote block with a url")
		}
		u, err := url.Parse(r.Remote.URL)
		if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
			return invalid("remote.url %q must be an absolute http or https URL", r.Remote.URL)
		}
		if u.User != nil {
			return invalid("put upstream credentials in remote.username and remote.password, not in the URL")
		}
		if r.Remote.MetadataTTL < 0 || r.Remote.Timeout < 0 {
			return invalid("remote durations must not be negative")
		}
	case Virtual:
		if r.Virtual == nil {
			return invalid("virtual repositories need a virtual block with members")
		}
		seen := map[string]bool{}
		for _, m := range r.Virtual.Members {
			if m == r.Name {
				return invalid("a virtual repository cannot contain itself")
			}
			if seen[m] {
				return invalid("member %q listed twice", m)
			}
			seen[m] = true
		}
		if r.Virtual.DefaultDeploy != "" && !seen[r.Virtual.DefaultDeploy] {
			return invalid("virtual.defaultDeploy %q must be one of the members", r.Virtual.DefaultDeploy)
		}
	default:
		return invalid("kind must be local, remote or virtual")
	}
	return nil
}

// storedConfig is what goes in the repositories.config column.
type storedConfig struct {
	AnonymousRead bool          `json:"anonymousRead,omitempty"`
	Local         *LocalConfig  `json:"local,omitempty"`
	Remote        *storedRemote `json:"remote,omitempty"`
	// DefaultDeploy for virtual repositories; members live in virtual_members.
	DefaultDeploy string `json:"defaultDeploy,omitempty"`
}

type storedRemote struct {
	URL            string   `json:"url"`
	Username       string   `json:"username,omitempty"`
	SealedPassword string   `json:"sealedPassword,omitempty"`
	Offline        bool     `json:"offline,omitempty"`
	MetadataTTL    Duration `json:"metadataTTL,omitempty"`
	Timeout        Duration `json:"timeout,omitempty"`
	Include        []string `json:"include,omitempty"`
	Exclude        []string `json:"exclude,omitempty"`
}

func (r *Repository) toStored() storedConfig {
	sc := storedConfig{Local: r.Local, AnonymousRead: r.AnonymousRead}
	if r.Remote != nil {
		sc.Remote = &storedRemote{
			URL: r.Remote.URL, Username: r.Remote.Username, SealedPassword: r.Remote.sealedPassword,
			Offline: r.Remote.Offline, MetadataTTL: r.Remote.MetadataTTL, Timeout: r.Remote.Timeout,
			Include: r.Remote.Include, Exclude: r.Remote.Exclude,
		}
	}
	if r.Virtual != nil {
		sc.DefaultDeploy = r.Virtual.DefaultDeploy
	}
	return sc
}

func (r *Repository) fromStored(sc storedConfig, members []string) {
	r.AnonymousRead = sc.AnonymousRead
	switch r.Kind {
	case Local:
		r.Local = sc.Local
		if r.Local == nil {
			r.Local = &LocalConfig{}
		}
	case Remote:
		if sc.Remote != nil {
			r.Remote = &RemoteConfig{
				URL: sc.Remote.URL, Username: sc.Remote.Username, sealedPassword: sc.Remote.SealedPassword,
				PasswordSet: sc.Remote.SealedPassword != "", Offline: sc.Remote.Offline,
				MetadataTTL: sc.Remote.MetadataTTL, Timeout: sc.Remote.Timeout,
				Include: sc.Remote.Include, Exclude: sc.Remote.Exclude,
			}
		}
	case Virtual:
		if members == nil {
			members = []string{}
		}
		r.Virtual = &VirtualConfig{Members: members, DefaultDeploy: sc.DefaultDeploy}
	}
}

// Clone returns a deep copy, so cached values are never shared with callers that modify them.
func (r *Repository) Clone() *Repository {
	c := *r
	if r.Local != nil {
		l := *r.Local
		c.Local = &l
	}
	if r.Remote != nil {
		rc := *r.Remote
		rc.Include = append([]string(nil), r.Remote.Include...)
		rc.Exclude = append([]string(nil), r.Remote.Exclude...)
		rc.Password = nil
		c.Remote = &rc
	}
	if r.Virtual != nil {
		v := *r.Virtual
		v.Members = append([]string(nil), r.Virtual.Members...)
		c.Virtual = &v
	}
	return &c
}
