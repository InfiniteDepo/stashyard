// SPDX-License-Identifier: Apache-2.0

package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/mail"
)

// API key expiry reminders by email (requirements §7.2). A scheduled job finds the reminders due and queues one
// job per reminder; iam.Store.SendReminder makes sure each is sent once, whichever node runs it.
const (
	remindersJobKind = "tokens.reminders"
	reminderJobKind  = "tokens.reminder"
	// remindersInterval is how often due reminders are looked for.
	remindersInterval = time.Hour
)

func (a *App) registerReminders() {
	a.Queue.Register(remindersJobKind, func(ctx context.Context, _ jobs.Job) error {
		due, err := a.IAM.DueReminders(ctx)
		if err != nil {
			return err
		}
		queued := false
		for _, r := range due {
			key := fmt.Sprintf("token-reminder:%d:%d:%d", r.TokenID, r.ExpiresAt.Unix(), r.Days)
			_, ok, err := jobs.Enqueue(ctx, a.Pool, reminderJobKind, r, jobs.EnqueueOptions{UniqueKey: key, MaxAttempts: 8})
			if err != nil {
				return err
			}
			queued = queued || ok
		}
		if queued {
			a.Queue.Kick()
		}
		return nil
	})
	a.Queue.Register(reminderJobKind, func(ctx context.Context, job jobs.Job) error {
		if a.Mail == nil {
			return jobs.Permanent(errors.New("email is not configured on this node (smtp.host)"))
		}
		var r iam.Reminder
		if err := json.Unmarshal(job.Payload, &r); err != nil {
			return jobs.Permanent(err)
		}
		sent, err := a.IAM.SendReminder(ctx, r, func(n iam.ReminderNotice) error {
			return a.Mail.Send(ctx, reminderMessage(n, a.Config.Server.PublicURL, time.Now()))
		})
		if sent {
			a.Log.Info("sent API key expiry reminder", "token", r.TokenID, "days", r.Days)
		}
		return err
	})
}

// reminderMessage is the email for one reminder.
func reminderMessage(n iam.ReminderNotice, publicURL string, now time.Time) mail.Message {
	days := max(1, int(math.Ceil(n.ExpiresAt.Sub(now).Hours()/24)))
	in := fmt.Sprintf("in %d days", days)
	if days == 1 {
		in = "within a day"
	}
	name := n.DisplayName
	if name == "" {
		name = n.Username
	}
	where := "on the API keys page of the Stashyard portal."
	if publicURL != "" {
		where = "on the API keys page:\n\n  " + strings.TrimSuffix(publicURL, "/") + "/tokens"
	}
	return mail.Message{
		To:      n.Email,
		Subject: fmt.Sprintf("Your Stashyard API key %q expires %s", n.TokenName, in),
		Body: fmt.Sprintf(`Hello %s,

your Stashyard API key %q (%s) expires on %s, %s.
Clients and pipelines that use it will be refused after that.

Rotate it in one click, or create a new key, %s

This is an automatic message from Stashyard. You get it %d and %d days before a key expires.
`, name, n.TokenName, n.TokenHint, n.ExpiresAt.UTC().Format("Monday 2 January 2006 at 15:04 MST"), in, where,
			iam.ReminderDays[0], iam.ReminderDays[len(iam.ReminderDays)-1]),
	}
}
