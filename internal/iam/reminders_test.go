// SPDX-License-Identifier: Apache-2.0

package iam_test

import (
	"context"
	"errors"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
)

// TestExpiryReminders covers which reminders are due and that each is sent once, even when every node of a
// cluster tries at the same time.
func TestExpiryReminders(t *testing.T) {
	pool := dbtest.New(t)
	s := iam.NewStore(pool, nil)
	ctx := context.Background()
	pol := iam.TokenPolicy{MaxLifetime: 365 * 24 * time.Hour, DefaultLifetime: 365 * 24 * time.Hour}
	owner := mustUser(t, s, iam.NewUser{Username: "owner", Email: "owner@example.com", Password: pw})
	noMail := mustUser(t, s, iam.NewUser{Username: "nomail", Password: pw})
	gone := mustUser(t, s, iam.NewUser{Username: "gone", Email: "gone@example.com", Password: pw})
	disabled := true
	if _, err := s.UpdateUser(ctx, "gone", iam.UserPatch{Disabled: &disabled}); err != nil {
		t.Fatal(err)
	}

	// key creates a key that was created `age` days ago and expires in `left` days.
	key := func(userID int64, name string, age, left int) *iam.Token {
		t.Helper()
		_, tok, err := s.CreateToken(ctx, userID, iam.NewToken{Name: name}, pol, iam.OriginAPI)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := pool.Exec(ctx, `UPDATE tokens SET created_at = now() - make_interval(days => $2),
			expires_at = now() + make_interval(days => $3) WHERE id = $1`, tok.ID, age, left); err != nil {
			t.Fatal(err)
		}
		return tok
	}
	month := key(owner.ID, "month", 300, 20)                                                    // the 30-day reminder
	week := key(owner.ID, "week", 300, 5)                                                       // past 30 days already: only the 7-day reminder
	key(owner.ID, "short-lived", 0, 10)                                                         // made for 10 days: no 30-day reminder, and 7 days not reached
	key(owner.ID, "later", 300, 40)                                                             // not yet
	key(noMail.ID, "no-address", 300, 20)                                                       // no email address
	key(gone.ID, "disabled-owner", 300, 20)                                                     // disabled owner
	if _, _, err := s.CreateCIToken(ctx, owner.ID, "ci", nil, true, 24*time.Hour); err != nil { // CI keys are short-lived
		t.Fatal(err)
	}

	due := func() map[int64]int {
		t.Helper()
		rs, err := s.DueReminders(ctx)
		if err != nil {
			t.Fatal(err)
		}
		out := map[int64]int{}
		for _, r := range rs {
			out[r.TokenID] = r.Days
		}
		return out
	}
	rs, err := s.DueReminders(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if got := due(); len(got) != 2 || got[month.ID] != 30 || got[week.ID] != 7 {
		t.Fatalf("due = %v, want month at 30 days and week at 7", got)
	}
	var monthR, weekR iam.Reminder
	for _, r := range rs {
		if r.TokenID == month.ID {
			monthR = r
		} else {
			weekR = r
		}
	}

	// Every node sends the same reminder at once: one email.
	var sends, won atomic.Int32
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(func() {
			sent, err := s.SendReminder(ctx, monthR, func(n iam.ReminderNotice) error {
				if n.Email != "owner@example.com" || n.TokenName != "month" || n.Username != "owner" {
					t.Errorf("notice = %+v", n)
				}
				sends.Add(1)
				time.Sleep(50 * time.Millisecond) // hold the claim while the others try
				return nil
			})
			if err != nil {
				t.Error(err)
			}
			if sent {
				won.Add(1)
			}
		})
	}
	wg.Wait()
	if n, w := sends.Load(), won.Load(); n != 1 || w != 1 {
		t.Errorf("sent %d times (%d reported), want once", n, w)
	}

	// A failed send is not recorded, so the reminder stays due and is retried.
	boom := errors.New("mail server down")
	if sent, err := s.SendReminder(ctx, weekR, func(iam.ReminderNotice) error { return boom }); sent || !errors.Is(err, boom) {
		t.Errorf("failed send = %v, %v", sent, err)
	}
	if got := due(); len(got) != 1 || got[week.ID] != 7 {
		t.Fatalf("after a failed send, due = %v", got)
	}
	if sent, err := s.SendReminder(ctx, weekR, func(iam.ReminderNotice) error { return nil }); !sent || err != nil {
		t.Errorf("retry = %v, %v", sent, err)
	}
	if got := due(); len(got) != 0 {
		t.Errorf("after sending, due = %v", got)
	}

	// The month key reaches 7 days with the same expiry: its 30-day reminder was sent, the 7-day one is due.
	if _, err := pool.Exec(ctx, `UPDATE token_reminders SET expires_at = now() + interval '5 days' WHERE token_id = $1;`, month.ID); err != nil {
		t.Fatal(err)
	}
	if _, err := pool.Exec(ctx, `UPDATE tokens SET expires_at = (SELECT expires_at FROM token_reminders WHERE token_id = $1)
		WHERE id = $1`, month.ID); err != nil {
		t.Fatal(err)
	}
	if got := due(); len(got) != 1 || got[month.ID] != 7 {
		t.Errorf("at 5 days left, due = %v, want the 7-day reminder", got)
	}

	// Rotating renews the expiry: nothing is due, and a reminder found before the rotation is not sent.
	if _, _, err := s.RotateToken(ctx, month.ID, pol); err != nil {
		t.Fatal(err)
	}
	if got := due(); len(got) != 0 {
		t.Errorf("after rotating, due = %v", got)
	}
	stale := monthR
	stale.Days = 7
	if sent, err := s.SendReminder(ctx, stale, func(iam.ReminderNotice) error {
		t.Error("sent a reminder for a rotated key")
		return nil
	}); sent || err != nil {
		t.Errorf("stale reminder = %v, %v", sent, err)
	}
}
