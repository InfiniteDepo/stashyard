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
}

func (e *DerivationChangedError) Error() string {
	return fmt.Sprintf("the keys derived from the secrets key would change (derivation fingerprint %s; the "+
		"cluster's is %s): apt and rpm signing keys, sign-in state and upload and registry tokens would change, "+
		"and apt and rpm clients would reject the repositories. Set secrets.derivationKey "+
		"(STASHYARD_SECRETS_DERIVATION_KEY) to the derivation key of the previous master key (`stashyard admin "+
		"derivation-key` prints it from that key), or set secrets.allowDerivationChange to accept new derived keys "+
		"(docs/how-to/rotate-master-key.md)", e.Node, e.Recorded)
}

// CheckDerivation compares the node's derivation root with the one the cluster records (by fingerprint: an HMAC
// keyed with the root, never the root), so that a changed secrets key cannot silently change the derived keys.
// The first node records its own. A derivation key that matches only when read as a master key (the legacy
// form of secrets.derivationKey) is used that way, with a warning. With allowChange, a different root is
// recorded instead of refused.
func (s *Store) CheckDerivation(ctx context.Context, allowChange bool) error {
	fp := s.box.DerivationFingerprint()
	if fp == "" {
		return nil
	}
	val, _ := json.Marshal(map[string]string{"fingerprint": fp})
	var recorded string
	err := s.pool.QueryRow(ctx, `SELECT value->>'fingerprint' FROM settings WHERE key = $1`, derivationSetting).Scan(&recorded)
	if errors.Is(err, pgx.ErrNoRows) {
		if _, err := s.pool.Exec(ctx, `INSERT INTO settings (key, value, updated_by) VALUES ($1, $2, 'stashyard')
			ON CONFLICT (key) DO NOTHING`, derivationSetting, val); err != nil {
			return fmt.Errorf("record the derivation fingerprint: %w", err)
		}
		err = s.pool.QueryRow(ctx, `SELECT value->>'fingerprint' FROM settings WHERE key = $1`, derivationSetting).Scan(&recorded)
	}
	if err != nil {
		return fmt.Errorf("read the derivation fingerprint: %w", err)
	}
	switch {
	case recorded == fp:
	case recorded == s.box.AltDerivationFingerprint():
		s.box.UseAltDerivation()
	case allowChange:
		if _, err := s.pool.Exec(ctx, `UPDATE settings SET value = $2, updated_by = 'stashyard', updated_at = now()
			WHERE key = $1`, derivationSetting, val); err != nil {
			return fmt.Errorf("record the derivation fingerprint: %w", err)
		}
		s.log.Warn("secrets: the derived keys changed (secrets.allowDerivationChange); apt and rpm clients need the "+
			"repositories' new public keys. Remove allowDerivationChange now", "was", recorded, "now", fp)
		return nil
	default:
		return &DerivationChangedError{Recorded: recorded, Node: fp}
	}
	if s.box.LegacyDerivation() {
		s.log.Warn("secrets: secrets.derivationKey holds a master key; replace it with the output of " +
			"`stashyard admin derivation-key` for that key, so the master key itself can be removed")
	}
	return nil
}
