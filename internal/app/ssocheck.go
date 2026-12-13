// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/jobs"
)

// ssoCheckJobKind refreshes the stored OIDC refresh tokens of providers with refreshCheck and re-checks the GitHub
// organizations and teams of users of providers with membershipCheck, every hour, so the API keys of users the
// provider no longer admits stop working (requirements §7.2; sso.CheckRefreshTokens).
const ssoCheckJobKind = "sso.refresh-check"

func (a *App) registerSSOCheck() {
	a.Queue.Register(ssoCheckJobKind, func(ctx context.Context, _ jobs.Job) error {
		rejected, err := a.sso.CheckRefreshTokens(ctx)
		for _, r := range rejected {
			a.Log.Info("the identity provider refused a user's token; their API keys stop until they sign in again",
				"user", r.Username, "provider", r.Provider, "reason", r.Reason)
			a.Audit.Record(ctx, audit.Entry{Actor: "system", Action: "user.idp-rejected", Target: r.Username, Success: true,
				Details: map[string]any{"provider": r.Provider, "reason": r.Reason}})
		}
		return err
	})
}
