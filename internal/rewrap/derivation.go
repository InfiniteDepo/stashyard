// SPDX-License-Identifier: Apache-2.0

package rewrap

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/settings"
)

// derivationSetting is the settings row recording the fingerprint of the cluster's derivation root.
const derivationSetting = settings.InternalPrefix + "secrets.derivationFingerprint"

// DerivationChangedError is returned by CheckDerivation when the node's derivation root is not the cluster's.
type DerivationChangedError struct {
	Recorded, Node string // the fingerprints
	// Allowed is the fingerprint secrets.allowDerivationChange named, if any.
	Allowed string
}

func (e *DerivationChangedError) Error() string {
	msg := fmt.Sprintf("the keys derived from the secrets key would change (this node's derivation fingerprint is %s; "+
		"the cluster's is %s): apt and rpm signing keys, sign-in state and upload and registry tokens would change, "+
		"and apt and rpm clients would reject the repositories. Set secrets.derivationKey "+
		"(STASHYARD_SECRETS_DERIVATION_KEY) to the derivation key of the previous master key (`stashyard admin "+
		"derivation-key` prints it from that key), or, to accept new derived keys, set "+
		"secrets.allowDerivationChange to %s (docs/how-to/rotate-master-key.md)", e.Node, e.Recorded, e.Recorded)
	if e.Allowed != "" {
		msg += fmt.Sprintf("; secrets.allowDerivationChange names %s, which is no longer the recorded fingerprint", e.Allowed)
	}
	return msg
}

// CheckDerivation compares the node's derivation root with the one the cluster records (by fingerprint: an HMAC
// keyed with the root, never the root), so that a changed secrets key cannot silently change the derived keys.
// The first node records its own. A derivation key that matches only when read as a master key (the legacy
// form of secrets.derivationKey) is used that way, with a warning. allowFrom, if set, names the recorded
// fingerprint this node's may replace: the replacement is conditional on it, so it happens once, and a node with
// yet another root refuses to start again.
func (s *Store) CheckDerivation(ctx context.Context, allowFrom string) error {
	fp := s.box.DerivationFingerprint()
	if fp == "" {
		return nil
	}
	val, _ := json.Marshal(map[string]string{"fingerprint": fp})
	read := func() (string, error) {
		var recorded string
		err := s.pool.QueryRow(ctx, `SELECT value->>'fingerprint' FROM settings WHERE key = $1`, derivationSetting).Scan(&recorded)
		return recorded, err
	}
	recorded, err := read()
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, 'stashyard')
			ON CONFLICT (key) DO NOTHING`, derivationSetting, val); err != nil {
			return fmt.Errorf("record the derivation fingerprint: %w", err)
		}
		recorded, err = read()
	}
	if err != nil {
		return fmt.Errorf("read the derivation fingerprint: %w", err)
	}
	switch {
	case recorded == fp:
	case recorded == s.box.AltDerivationFingerprint():
		s.box.UseAltDerivation()
	case allowFrom != "" && allowFrom == recorded:
		tag, err := s.pool.Exec(ctx, `UPDATE settings SET value = $2, updated_by = 'stashyard', updated_at = now()
			WHERE key = $1 AND value->>'fingerprint' = $3`, derivationSetting, val, allowFrom)
		if err != nil {
			return fmt.Errorf("record the derivation fingerprint: %w", err)
		}
		if tag.RowsAffected() == 0 {
			// Another node replaced it meanwhile: compare with what it recorded.
			if now, err := read(); err != nil || now != fp {
				return &DerivationChangedError{Recorded: now, Node: fp, Allowed: allowFrom}
			}
			return nil
		}
		s.log.Warn("secrets: the derived keys changed (secrets.allowDerivationChange); apt and rpm clients need the "+
			"repositories' new public keys. Remove allowDerivationChange now", "was", recorded, "now", fp)
		return nil
	default:
		return &DerivationChangedError{Recorded: recorded, Node: fp, Allowed: allowFrom}
	}
	if s.box.LegacyDerivation() {
		s.log.Warn("secrets: secrets.derivationKey holds a master key; replace it with the output of " +
			"`stashyard admin derivation-key` for that key, so the master key itself can be removed")
	}
	return nil
}
