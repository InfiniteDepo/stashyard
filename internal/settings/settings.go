// SPDX-License-Identifier: Apache-2.0

// Package settings holds the server-wide settings admins can change at run time from the portal, the REST API or
// config as code (requirements §7.1, §8): the global vulnerability policy, the API key policy and build retention. The
// configuration file and environment give each setting's default; a value saved here is stored in PostgreSQL,
// overrides that default on every node, and can be reset to it. Every other setting is configuration-only (see
// docs/configuration.md).
package settings

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/notify"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Topic is the notification topic for changed settings.
const Topic = "settings"

// Setting keys.
const (
	VulnerabilityPolicy = "vulnerabilityPolicy"
	TokenPolicy         = "tokenPolicy"
	// BuildRetention deletes old builds (ADR 0022). Its configured value is none: there is no retention until an
	// admin saves one.
	BuildRetention = "buildRetention"
)

// InternalPrefix starts the keys of rows the server keeps in the settings table for itself, such as the master
// key's derivation fingerprint (package rewrap). They are not settings: Load skips them.
const InternalPrefix = "_"

// Keys lists the settings, in display order.
var Keys = []string{VulnerabilityPolicy, TokenPolicy, BuildRetention}

// Sources of a setting's value.
const (
	SourceConfig   = "config"
	SourceDatabase = "database"
)

// ErrUnknown is returned for a key that is not a setting.
var ErrUnknown = errors.New("no such setting")

// ErrInvalid wraps an invalid value.
var ErrInvalid = errors.New("invalid setting")

// Tokens is the API key policy as the API and config as code write it: lifetimes as duration strings, with days
// ("365d") accepted.
type Tokens struct {
	MaxLifetime      iam.Duration `json:"maxLifetime"`
	DefaultLifetime  iam.Duration `json:"defaultLifetime"`
	AllowNonExpiring bool         `json:"allowNonExpiring"`
}

func tokensOf(p iam.TokenPolicy) Tokens {
	return Tokens{MaxLifetime: iam.Duration(p.MaxLifetime), DefaultLifetime: iam.Duration(p.DefaultLifetime),
		AllowNonExpiring: p.AllowNonExpiring}
}

// apply sets the fields of p that Tokens holds, keeping the others (they are configuration-only).
func (t Tokens) apply(p iam.TokenPolicy) iam.TokenPolicy {
	p.MaxLifetime, p.DefaultLifetime, p.AllowNonExpiring = time.Duration(t.MaxLifetime), time.Duration(t.DefaultLifetime), t.AllowNonExpiring
	return p
}

func (t Tokens) validate() error {
	if t.MaxLifetime <= 0 || t.DefaultLifetime <= 0 {
		return fmt.Errorf("%w: maxLifetime and defaultLifetime must be positive", ErrInvalid)
	}
	return nil
}

// Value is a setting as the API shows it.
type Value struct {
	// Value is the effective value.
	Value any `json:"value"`
	// Source is config (the configuration file or environment) or database (saved by an admin).
	Source string `json:"source"`
	// Config is the value from the configuration, which a reset returns to.
	Config    any        `json:"config"`
	UpdatedBy string     `json:"updatedBy,omitempty"`
	UpdatedAt *time.Time `json:"updatedAt,omitempty"`
}

type row struct {
	// value is the decoded value (repo.VulnPolicy or Tokens), or nil if this version cannot read the saved one.
	value     any
	updatedBy string
	updatedAt time.Time
}

// Store reads and writes settings. It keeps the saved values in memory, reloaded on every node when one changes.
type Store struct {
	pool   *pgxpool.Pool
	log    *slog.Logger
	vuln   repo.VulnPolicy
	tokens iam.TokenPolicy

	// loading serialises loads, so a load that read older values cannot replace those of a later one.
	loading sync.Mutex
	mu      sync.RWMutex
	rows    map[string]row
}

// New returns a Store whose defaults are the configured values. Call Load before use.
func New(pool *pgxpool.Pool, bus *notify.Bus, log *slog.Logger, vuln repo.VulnPolicy, tokens iam.TokenPolicy) *Store {
	if log == nil {
		log = slog.New(slog.DiscardHandler)
	}
	s := &Store{pool: pool, log: log, vuln: vuln, tokens: tokens, rows: map[string]row{}}
	if bus != nil {
		reload := func() {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			defer cancel()
			if err := s.Load(ctx); err != nil {
				s.log.Error("reload settings", "err", err)
			}
		}
		bus.Subscribe(Topic, func(string) { reload() })
		bus.OnReset(reload)
	}
	return s
}

// Load reads the saved settings.
func (s *Store) Load(ctx context.Context) error {
	s.loading.Lock()
	defer s.loading.Unlock()
	// Keys starting with InternalPrefix are the server's own records, not settings.
	rows, err := s.pool.Query(ctx, "SELECT key, value, updated_by, updated_at FROM settings WHERE NOT starts_with(key, $1)", InternalPrefix)
	if err != nil {
		return err
	}
	loaded := map[string]row{}
	for rows.Next() {
		var k string
		var raw json.RawMessage
		var r row
		if err := rows.Scan(&k, &raw, &r.updatedBy, &r.updatedAt); err != nil {
			rows.Close()
			return err
		}
		if v, err := decodeSaved(k, raw); err != nil {
			s.log.Error("a saved setting cannot be read; using the configured value", "setting", k, "err", err)
		} else {
			r.value = v
		}
		loaded[k] = r
	}
	if err := rows.Err(); err != nil {
		return err
	}
	s.mu.Lock()
	s.rows = loaded
	s.mu.Unlock()
	return nil
}

// Overridden lists the settings whose saved value overrides the configuration.
func (s *Store) Overridden() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	var out []string
	for _, k := range Keys {
		if _, ok := s.rows[k]; ok {
			out = append(out, k)
		}
	}
	return out
}

// decodeSaved reads a stored value. It is lenient about unknown fields, which a newer version may have saved.
func decodeSaved(key string, raw []byte) (any, error) {
	switch key {
	case VulnerabilityPolicy:
		var p repo.VulnPolicy
		err := json.Unmarshal(raw, &p)
		return p, err
	case TokenPolicy:
		var t Tokens
		err := json.Unmarshal(raw, &t)
		return t, err
	case BuildRetention:
		var r repo.BuildRetention
		err := json.Unmarshal(raw, &r)
		return &r, err
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknown, key)
}

// saved returns the decoded saved value of key, if there is one this version can read.
func (s *Store) saved(key string) (any, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	r, ok := s.rows[key]
	return r.value, ok && r.value != nil
}

// VulnPolicy returns the effective global vulnerability policy.
func (s *Store) VulnPolicy() repo.VulnPolicy {
	if v, ok := s.saved(VulnerabilityPolicy); ok {
		return v.(repo.VulnPolicy)
	}
	return s.vuln
}

// TokenPolicy returns the effective API key policy.
func (s *Store) TokenPolicy() iam.TokenPolicy {
	if v, ok := s.saved(TokenPolicy); ok {
		return v.(Tokens).apply(s.tokens)
	}
	return s.tokens
}

// BuildRetention returns the build retention setting, or nil if none is saved.
func (s *Store) BuildRetention() *repo.BuildRetention {
	if v, ok := s.saved(BuildRetention); ok {
		return v.(*repo.BuildRetention)
	}
	return nil
}

// Get returns a setting with its source.
func (s *Store) Get(key string) (*Value, error) {
	var eff, cfg any
	switch key {
	case VulnerabilityPolicy:
		eff, cfg = s.VulnPolicy(), s.vuln
	case TokenPolicy:
		eff, cfg = tokensOf(s.TokenPolicy()), tokensOf(s.tokens)
	case BuildRetention:
		var none *repo.BuildRetention
		eff, cfg = s.BuildRetention(), none
	default:
		return nil, fmt.Errorf("%w: %q", ErrUnknown, key)
	}
	v := &Value{Value: eff, Source: SourceConfig, Config: cfg}
	s.mu.RLock()
	r, ok := s.rows[key]
	s.mu.RUnlock()
	if ok {
		v.Source, v.UpdatedBy, v.UpdatedAt = SourceDatabase, r.updatedBy, &r.updatedAt
	}
	return v, nil
}

// Decode parses and validates a value for key, returning it in its stored form.
func Decode(key string, raw []byte) (any, error) {
	dec := func(v any) error {
		d := json.NewDecoder(bytes.NewReader(raw))
		d.DisallowUnknownFields()
		if err := d.Decode(v); err != nil {
			return fmt.Errorf("%w: %s: %w", ErrInvalid, key, err)
		}
		return nil
	}
	switch key {
	case VulnerabilityPolicy:
		var p repo.VulnPolicy
		if err := dec(&p); err != nil {
			return nil, err
		}
		if err := p.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, key, err)
		}
		return p, nil
	case TokenPolicy:
		var t Tokens
		if err := dec(&t); err != nil {
			return nil, err
		}
		if err := t.validate(); err != nil {
			return nil, err
		}
		return t, nil
	case BuildRetention:
		var r repo.BuildRetention
		if err := dec(&r); err != nil {
			return nil, err
		}
		if err := r.Validate(); err != nil {
			return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
		}
		return &r, nil
	}
	return nil, fmt.Errorf("%w: %q", ErrUnknown, key)
}

// Put saves a value (from Decode) for key, which then overrides the configuration on every node. It reports
// whether anything changed: saving the value already saved writes nothing and notifies no one.
func (s *Store) Put(ctx context.Context, key string, value any, actor string) (bool, error) {
	b, err := json.Marshal(value)
	if err != nil {
		return false, err
	}
	if cur, ok := s.saved(key); ok {
		if c, err := json.Marshal(cur); err == nil && bytes.Equal(b, c) {
			return false, nil
		}
	}
	err = pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		if _, err := tx.Exec(ctx, `INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, $3)
			ON CONFLICT (key) DO UPDATE SET value = $2, updated_by = $3, updated_at = now()`, key, b, actor); err != nil {
			return err
		}
		return notify.Publish(ctx, tx, Topic, key)
	})
	if err != nil {
		return false, err
	}
	return true, s.Load(ctx)
}

// Reset deletes the saved value of key, so the configured one applies again. It reports whether there was one.
func (s *Store) Reset(ctx context.Context, key string) (bool, error) {
	if _, err := s.Get(key); err != nil {
		return false, err
	}
	var deleted bool
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, "DELETE FROM settings WHERE key = $1", key)
		if err != nil {
			return err
		}
		deleted = tag.RowsAffected() > 0
		if !deleted {
			return nil
		}
		return notify.Publish(ctx, tx, Topic, key)
	})
	if err != nil {
		return false, err
	}
	return deleted, s.Load(ctx)
}
