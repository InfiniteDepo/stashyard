// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"time"

	"github.com/infinitedepo/stashyard/internal/jobs"
)

// scimRevokeJobKind revokes, every hour, the API keys SCIM disabled with their owner (active=false) that have been
// disabled for auth.scim.revokeDisabledAfter (docs/how-to/scim.md). It is a queued job, so one node runs it at a
// time across the cluster; each key is deleted once, by the DELETE that returns it, and audited as token.revoke by
// system in the same transaction.
const scimRevokeJobKind = "scim.revoke-disabled-keys"

func (a *App) registerSCIMRevoke() {
	after := time.Duration(a.Config.Auth.SCIM.RevokeDisabledAfter)
	a.Queue.Register(scimRevokeJobKind, func(ctx context.Context, _ jobs.Job) error {
		revoked, err := a.IAM.RevokeDisabledTokens(ctx, after)
		for _, t := range revoked { // audited by RevokeDisabledTokens, with the DELETE
			a.Log.Info("revoked an API key SCIM disabled with its owner", "owner", t.Owner, "key", t.ID,
				"disabledAt", t.DisabledAt)
		}
		return err
	})
}
