// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"errors"
	"fmt"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/ldapauth"
)

// Directory account sync (requirements §7.2). A user removed from the LDAP directory, or disabled in Active
// Directory, can no longer sign in, but their API keys do not go through the directory. A scheduled job looks
// every enabled LDAP user up with the service account and disables the ones that are gone, which stops their
// keys and ends their sessions. It never enables anyone again: an administrator does that.
const (
	ldapSyncJobKind = "ldap.sync"
	// ldapSyncSafetyMin and ldapSyncSafetyShare guard against a misconfigured directory (a changed filter or
	// base) disabling everyone: with at least ldapSyncSafetyMin users checked, the job disables none if more
	// than this share of them would go.
	ldapSyncSafetyMin   = 4
	ldapSyncSafetyShare = 0.5
)

func (a *App) registerLDAPSync() {
	a.Queue.Register(ldapSyncJobKind, func(ctx context.Context, _ jobs.Job) error {
		if a.directory == nil {
			return nil
		}
		return a.syncDirectoryUsers(ctx)
	})
}

// syncDirectoryUsers disables the enabled LDAP users the directory says are gone or disabled.
func (a *App) syncDirectoryUsers(ctx context.Context) error {
	all, err := a.IAM.ListUsers(ctx)
	if err != nil {
		return err
	}
	var users []*iam.User
	var accounts []ldapauth.Account
	for _, u := range all {
		if u.Source == ldapauth.Source && !u.Disabled {
			users = append(users, u)
			accounts = append(accounts, ldapauth.Account{Username: u.Username, ExternalID: u.ExternalID()})
		}
	}
	if len(users) == 0 {
		return nil
	}
	statuses, err := a.directory.Check(ctx, accounts)
	if err != nil {
		return fmt.Errorf("check directory users: %w", err)
	}
	var gone []int
	var active []int64
	for i, s := range statuses {
		switch s {
		case ldapauth.Gone, ldapauth.Disabled:
			gone = append(gone, i)
		case ldapauth.Active:
			active = append(active, users[i].ID)
		}
	}
	// The directory vouches for the others, as a sign-in would (auth.tokens.ssoInactivityLimit).
	if err := a.IAM.ConfirmExternalUsers(ctx, active); err != nil {
		return err
	}
	if tooManyGone(len(users), len(gone)) {
		// Permanent: retrying will not change the answer before the next scheduled run.
		return jobs.Permanent(fmt.Errorf("the directory reports %d of %d LDAP users gone or disabled; disabling none, "+
			"check auth.ldap (userBaseDN, userFilter) or disable them by hand", len(gone), len(users)))
	}
	disabled := true
	var errs []error
	for _, i := range gone {
		u, reason := users[i], "removed from the directory"
		if statuses[i] == ldapauth.Disabled {
			reason = "disabled in the directory"
		}
		if _, err := a.IAM.UpdateUser(ctx, u.Username, iam.UserPatch{Disabled: &disabled}); err != nil {
			errs = append(errs, fmt.Errorf("disable %s: %w", u.Username, err))
			continue
		}
		a.Log.Info("disabled a directory user", "user", u.Username, "reason", reason)
		a.Audit.Record(ctx, audit.Entry{Actor: "system", Action: "user.disable", Target: u.Username, Success: true,
			Details: map[string]any{"reason": reason}})
	}
	return errors.Join(errs...)
}

// tooManyGone reports whether disabling gone of checked users looks like a misconfiguration rather than people
// leaving.
func tooManyGone(checked, gone int) bool {
	return checked >= ldapSyncSafetyMin && float64(gone) > ldapSyncSafetyShare*float64(checked)
}
