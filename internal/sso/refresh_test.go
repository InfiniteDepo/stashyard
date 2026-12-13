// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"context"
	"io"
	"net/http"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/prometheus/client_golang/prometheus/testutil"

	"github.com/infinitedepo/stashyard/internal/metrics"
)

// TestOIDCRefreshCheck: with refreshCheck, a sign-in keeps the user's refresh token, sealed; the hourly check
// refreshes it (storing the rotated one) and confirms the user, and marks the user rejected once the provider no
// longer knows them. A provider that is down changes nothing. Signing in again clears the mark.
func TestOIDCRefreshCheck(t *testing.T) {
	idp := newFakeOIDC(t)
	h := newHarness(t, idp.Client(), []OIDCConfig{{Name: "corp", Issuer: idp.URL, ClientID: "stashyard",
		ClientSecret: "s", RefreshCheck: true}}, nil)
	ctx := context.Background()
	idp.claims = map[string]any{"sub": "user-1", "preferred_username": "dana", "email": "owner@example.com"}
	login := func() {
		t.Helper()
		res, err := h.client.Get(h.srv.URL + "/api/v1/auth/oidc/corp/login")
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(res.Body)
		_ = res.Body.Close()
		if res.StatusCode != http.StatusOK {
			t.Fatalf("login: %d %s", res.StatusCode, body)
		}
	}
	login()
	if !h.sso.RefreshCheckEnabled() {
		t.Error("refresh check not enabled")
	}
	stored := func() string {
		t.Helper()
		toks, err := h.store.RefreshTokens(ctx, []string{"oidc:corp"})
		if err != nil || len(toks) > 1 {
			t.Fatalf("stored tokens: %v %v", toks, err)
		}
		if len(toks) == 0 {
			return ""
		}
		return toks[0].Sealed
	}
	first := stored()
	idp.mu.Lock()
	for rt := range idp.refresh {
		if first == "" || strings.Contains(first, rt) {
			t.Errorf("refresh token not kept sealed: %q", first)
		}
	}
	idp.mu.Unlock()

	// The provider still knows the user: confirmed, and the rotated token is kept.
	rejected, err := h.sso.CheckRefreshTokens(ctx)
	if err != nil || len(rejected) != 0 {
		t.Fatalf("check: %v %v", rejected, err)
	}
	if second := stored(); second == "" || second == first {
		t.Error("the rotated refresh token was not stored")
	}
	u, _ := h.store.GetUser(ctx, "dana")
	if u.IdPConfirmedAt == nil || u.IdPRejectedAt != nil {
		t.Errorf("after a good refresh: %+v", u)
	}

	// The provider is down: nothing changes.
	idp.refreshDown = true
	before := testutil.ToFloat64(metrics.IdPRefreshFailures.WithLabelValues("oidc:corp"))
	confirmedAt := func() time.Time {
		u, _ := h.store.GetUser(ctx, "dana")
		return *u.IdPConfirmedAt
	}
	was := confirmedAt()
	if rejected, err := h.sso.CheckRefreshTokens(ctx); err != nil || len(rejected) != 0 {
		t.Errorf("provider down: %v %v", rejected, err)
	}
	idp.refreshDown = false
	if u, _ := h.store.GetUser(ctx, "dana"); u.IdPRejectedAt != nil {
		t.Error("rejected while the provider was down")
	}
	// Not confirmed, so the inactivity limit keeps running; and counted.
	if !confirmedAt().Equal(was) {
		t.Error("a failed refresh confirmed the user")
	}
	if got := testutil.ToFloat64(metrics.IdPRefreshFailures.WithLabelValues("oidc:corp")); got != before+1 {
		t.Errorf("refresh failures metric = %v, want %v", got, before+1)
	}

	// Removed at the provider: rejected, and the token is dropped.
	idp.gone["user-1"] = true
	rejected, err = h.sso.CheckRefreshTokens(ctx)
	if err != nil || len(rejected) != 1 || rejected[0].Username != "dana" || !strings.Contains(rejected[0].Reason, "invalid_grant") {
		t.Fatalf("removed user: %v %v", rejected, err)
	}
	if u, _ := h.store.GetUser(ctx, "dana"); u.IdPRejectedAt == nil || u.KeyBlock(0, *u.IdPRejectedAt) == "" {
		t.Errorf("removed user not rejected: %+v", u)
	}
	if stored() != "" {
		t.Error("the token of a rejected user was kept")
	}

	// Back at the provider and signed in again: not rejected, checked again.
	delete(idp.gone, "user-1")
	login()
	if u, _ := h.store.GetUser(ctx, "dana"); u.IdPRejectedAt != nil || stored() == "" {
		t.Errorf("after signing in again: %+v", u)
	}

	// Without refreshCheck, no token is kept and existing ones are dropped at the next check.
	plain := newHarness(t, idp.Client(), []OIDCConfig{{Name: "corp", Issuer: idp.URL, ClientID: "stashyard", ClientSecret: "s"}}, nil)
	if plain.sso.RefreshCheckEnabled() || slices.Contains(plain.sso.oidc["corp"].cfg.Scopes, "offline_access") {
		t.Error("refresh check on without refreshCheck")
	}
	if !slices.Contains(h.sso.oidc["corp"].cfg.Scopes, "offline_access") {
		t.Error("refreshCheck did not ask for offline_access")
	}
}
