// SPDX-License-Identifier: Apache-2.0

package iam

import (
	"context"
	"errors"
	"time"

	"github.com/jackc/pgx/v5"
)

// ReminderDays are the days before expiry at which owners are reminded of their API keys (requirements §7.2),
// largest first.
var ReminderDays = []int{30, 7}

// Reminder is an expiry reminder due for one key.
type Reminder struct {
	TokenID int64 `json:"tokenID"`
	// ExpiresAt is the key's expiry when the reminder became due; a rotated key has a new one.
	ExpiresAt time.Time `json:"expiresAt"`
	Days      int       `json:"days"`
}

// ReminderNotice is what a reminder tells the key's owner.
type ReminderNotice struct {
	Reminder
	TokenName   string
	TokenHint   string
	Username    string
	DisplayName string
	Email       string
}

// reminderDue selects keys for which the reminder at d.days is due: an API key that expires within that many
// days, was created with a longer lifetime (a key made for 10 days gets no 30-day reminder), whose owner is
// enabled and has an email address, and for which neither this reminder nor a later one (fewer days) was sent for
// its current expiry.
const reminderDue = `t.origin = 'api' AND t.expires_at > now()
	AND t.expires_at <= now() + make_interval(days => d.days)
	AND t.expires_at - t.created_at > make_interval(days => d.days)
	AND NOT u.disabled AND u.email <> ''
	AND NOT EXISTS (SELECT 1 FROM token_reminders r
		WHERE r.token_id = t.id AND r.expires_at = t.expires_at AND r.days `

// reminderNotSent and reminderNotSentOther complete reminderDue: no reminder at this threshold or a later one, or
// (inside SendReminder, which has just recorded this one) no reminder at a later threshold.
const (
	reminderNotSent      = "<= d.days)"
	reminderNotSentOther = "< d.days)"
)

// DueReminders lists the reminders due now: for each key, only the latest threshold it has reached, so a key
// that skipped past 30 days (for example while reminders were not configured) gets the 7-day reminder alone.
func (s *Store) DueReminders(ctx context.Context) ([]Reminder, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT ON (t.id) t.id, t.expires_at, d.days
		FROM tokens t JOIN users u ON u.id = t.user_id CROSS JOIN unnest($1::int[]) AS d(days)
		WHERE `+reminderDue+reminderNotSent+`
		ORDER BY t.id, d.days`, ReminderDays)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, func(row pgx.CollectableRow) (Reminder, error) {
		var r Reminder
		err := row.Scan(&r.TokenID, &r.ExpiresAt, &r.Days)
		return r, err
	})
}

// SendReminder sends one reminder at most once, however many nodes try at the same time. It records the reminder
// and calls send in one transaction: a concurrent attempt waits on the record and then finds it, and a failed send
// rolls the record back so the reminder can be retried. It returns false, without calling send, when the reminder
// was already sent or is no longer due (the key was rotated, revoked or has expired, or its owner was disabled).
func (s *Store) SendReminder(ctx context.Context, r Reminder, send func(ReminderNotice) error) (bool, error) {
	sent := false
	err := pgx.BeginFunc(ctx, s.pool, func(tx pgx.Tx) error {
		tag, err := tx.Exec(ctx, `INSERT INTO token_reminders (token_id, expires_at, days) VALUES ($1, $2, $3)
			ON CONFLICT DO NOTHING`, r.TokenID, r.ExpiresAt, r.Days)
		if err != nil || tag.RowsAffected() == 0 {
			return err
		}
		n := ReminderNotice{Reminder: r}
		// Check again, now under the record: the key may have changed since the reminder was found.
		err = tx.QueryRow(ctx, `SELECT t.name, t.hint, u.username, u.display_name, u.email
			FROM tokens t JOIN users u ON u.id = t.user_id CROSS JOIN (SELECT $3::int AS days) d
			WHERE t.id = $1 AND t.expires_at = $2 AND `+reminderDue+reminderNotSentOther,
			r.TokenID, r.ExpiresAt, r.Days).Scan(&n.TokenName, &n.TokenHint, &n.Username, &n.DisplayName, &n.Email)
		if errors.Is(err, pgx.ErrNoRows) {
			return errNotDue
		}
		if err != nil {
			return err
		}
		if err := send(n); err != nil {
			return err
		}
		sent = true
		return nil
	})
	if errors.Is(err, errNotDue) {
		return false, nil
	}
	return sent, err
}

var errNotDue = errors.New("reminder no longer due")
