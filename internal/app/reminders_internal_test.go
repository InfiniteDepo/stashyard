// SPDX-License-Identifier: Apache-2.0

package app

import (
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
)

func TestReminderMessage(t *testing.T) {
	now := time.Date(2027, 1, 1, 12, 0, 0, 0, time.UTC)
	n := iam.ReminderNotice{
		Reminder:  iam.Reminder{TokenID: 1, Days: 7, ExpiresAt: now.Add(6*24*time.Hour + time.Hour)},
		TokenName: "ci", TokenHint: "sy_abcdef…", Username: "owner", DisplayName: "Owner Example", Email: "owner@example.com",
	}
	m := reminderMessage(n, "https://registry.example.org/", now)
	if m.To != "owner@example.com" || m.Subject != `Your Stashyard API key "ci" expires in 7 days` {
		t.Errorf("message = %+v", m)
	}
	for _, want := range []string{"Hello Owner Example,", "(sy_abcdef…)", "Thursday 7 January 2027 at 13:00 UTC",
		"https://registry.example.org/tokens\n", "30 and 7 days"} {
		if !strings.Contains(m.Body, want) {
			t.Errorf("body lacks %q:\n%s", want, m.Body)
		}
	}
	n.DisplayName, n.ExpiresAt = "", now.Add(time.Hour)
	m = reminderMessage(n, "", now)
	if !strings.HasSuffix(m.Subject, "expires within a day") || !strings.Contains(m.Body, "Hello owner,") ||
		!strings.Contains(m.Body, "API keys page of the Stashyard portal.") {
		t.Errorf("message = %+v", m)
	}
}
