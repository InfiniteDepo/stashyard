// SPDX-License-Identifier: Apache-2.0

package settings_test

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/settings"
)

func TestStore(t *testing.T) {
	ctx := context.Background()
	pool := dbtest.New(t)
	cfgVuln := repo.VulnPolicy{Mode: "report-only"}
	cfgTokens := iam.TokenPolicy{MaxLifetime: 365 * 24 * time.Hour, DefaultLifetime: 90 * 24 * time.Hour,
		SSOInactivityLimit: 90 * 24 * time.Hour}
	s := settings.New(pool, nil, nil, cfgVuln, cfgTokens)
	if err := s.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if s.TokenPolicy().MaxLifetime != cfgTokens.MaxLifetime || s.VulnPolicy().Mode != "report-only" || len(s.Overridden()) != 0 {
		t.Fatal("a new store does not use the configuration")
	}

	v, err := settings.Decode(settings.TokenPolicy, []byte(`{"maxLifetime":"30d","defaultLifetime":"7d"}`))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.Put(ctx, settings.TokenPolicy, v, "alice"); err != nil || !changed {
		t.Fatalf("put = %v, %v", changed, err)
	}
	// The same value, written differently, changes nothing.
	same, err := settings.Decode(settings.TokenPolicy, []byte(`{"defaultLifetime":"168h","maxLifetime":"720h"}`))
	if err != nil {
		t.Fatal(err)
	}
	if changed, err := s.Put(ctx, settings.TokenPolicy, same, "bob"); err != nil || changed {
		t.Errorf("put of the same value = %v, %v", changed, err)
	}
	got := s.TokenPolicy()
	if got.MaxLifetime != 30*24*time.Hour || got.DefaultLifetime != 7*24*time.Hour {
		t.Errorf("token policy = %+v", got)
	}
	// Fields the setting does not hold keep their configured values.
	if got.SSOInactivityLimit != cfgTokens.SSOInactivityLimit {
		t.Errorf("SSO inactivity limit = %v, want the configured %v", got.SSOInactivityLimit, cfgTokens.SSOInactivityLimit)
	}

	// Another node (a store started later) reads the saved value at start-up.
	other := settings.New(pool, nil, nil, cfgVuln, cfgTokens)
	if err := other.Load(ctx); err != nil {
		t.Fatal(err)
	}
	val, err := other.Get(settings.TokenPolicy)
	if err != nil {
		t.Fatal(err)
	}
	if val.Source != settings.SourceDatabase || val.UpdatedBy != "alice" || val.UpdatedAt == nil {
		t.Errorf("value on another node = %+v", val)
	}
	if o := other.Overridden(); len(o) != 1 || o[0] != settings.TokenPolicy {
		t.Errorf("overridden = %v", o)
	}

	// A saved value this version cannot read falls back to the configuration rather than failing.
	if _, err := pool.Exec(ctx, `UPDATE settings SET value = '{"maxLifetime": 5}' WHERE key = 'tokenPolicy'`); err != nil {
		t.Fatal(err)
	}
	if err := other.Load(ctx); err != nil {
		t.Fatal(err)
	}
	if other.TokenPolicy().MaxLifetime != cfgTokens.MaxLifetime {
		t.Errorf("unreadable saved policy: max lifetime = %v", other.TokenPolicy().MaxLifetime)
	}

	deleted, err := s.Reset(ctx, settings.TokenPolicy)
	if err != nil || !deleted {
		t.Fatalf("reset = %v, %v", deleted, err)
	}
	if deleted, _ := s.Reset(ctx, settings.TokenPolicy); deleted {
		t.Error("a second reset deleted something")
	}
	if s.TokenPolicy().MaxLifetime != cfgTokens.MaxLifetime {
		t.Error("reset did not return to the configuration")
	}
	if _, err := s.Reset(ctx, "storage"); !errors.Is(err, settings.ErrUnknown) {
		t.Errorf("reset of an unknown key: %v", err)
	}
}

func TestDecode(t *testing.T) {
	for _, c := range []struct {
		key, raw string
		want     error
	}{
		{settings.VulnerabilityPolicy, `{"mode":"block","severities":["critical","high"]}`, nil},
		{settings.VulnerabilityPolicy, `{"mode":"sometimes"}`, settings.ErrInvalid},
		{settings.VulnerabilityPolicy, `{"mode":"block","extra":1}`, settings.ErrInvalid},
		{settings.TokenPolicy, `{"maxLifetime":"30d","defaultLifetime":"7d","allowNonExpiring":true}`, nil},
		{settings.TokenPolicy, `{"maxLifetime":"30d"}`, settings.ErrInvalid},
		{settings.TokenPolicy, `{"maxLifetime":"-1h","defaultLifetime":"1h"}`, settings.ErrInvalid},
		{settings.TokenPolicy, `[]`, settings.ErrInvalid},
		{"storage", `{}`, settings.ErrUnknown},
	} {
		_, err := settings.Decode(c.key, []byte(c.raw))
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("Decode(%s, %s) = %v, want %v", c.key, c.raw, err, c.want)
		}
	}
}
