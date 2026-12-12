// SPDX-License-Identifier: Apache-2.0

package app_test

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/config"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/mail"
)

type mailpitMessage struct {
	ID      string
	Subject string
	To      []struct{ Address string }
}

// mailTo lists the messages the test SMTP sink (mailpit) received for an address.
func mailTo(t *testing.T, api, addr string) []mailpitMessage {
	t.Helper()
	var out struct{ Messages []mailpitMessage }
	r := do(t, "GET", api+"/api/v1/search?query="+url.QueryEscape(`to:"`+addr+`"`), nil, nil)
	if r.code != http.StatusOK {
		t.Fatalf("mailpit search: %d %s", r.code, r.body)
	}
	r.json(t, &out)
	return out.Messages
}

// TestExpiryReminderEmail sends the 30-day reminder for an API key once, from a two-node cluster in which both
// nodes look for due reminders, and shows the key in the portal's reminder list.
func TestExpiryReminderEmail(t *testing.T) {
	addr, api := os.Getenv("STASHYARD_TEST_SMTP_ADDR"), os.Getenv("STASHYARD_TEST_MAILPIT_URL")
	if addr == "" || api == "" {
		t.Skip("STASHYARD_TEST_SMTP_ADDR and STASHYARD_TEST_MAILPIT_URL not set (see test/services/up.sh)")
	}
	host, p, _ := net.SplitHostPort(addr)
	port, _ := strconv.Atoi(p)
	nodes := clusterWith(t, 2, func(c *config.Config) {
		c.Server.PublicURL = "https://registry.example.org"
		c.SMTP = mail.Config{Host: host, Port: port, TLS: mail.TLSNone, From: "Stashyard <stashyard@example.org>"}
	})
	a := nodes[0]
	ctx := context.Background()

	b := make([]byte, 6)
	_, _ = rand.Read(b)
	to := "owner-" + hex.EncodeToString(b) + "@example.com"
	mustDo(t, 201, "POST", a.url+"/api/v1/users", `{"username":"owner","email":"`+to+`","password":"`+userPW+`"}`, admin)
	u, err := a.app.IAM.GetUser(ctx, "owner")
	if err != nil {
		t.Fatal(err)
	}
	_, tok, err := a.app.IAM.CreateToken(ctx, u.ID, iam.NewToken{Name: "deploy-key"}, a.app.Config.Auth.Tokens, iam.OriginAPI)
	if err != nil {
		t.Fatal(err)
	}
	// A year-long key with 20 days left.
	if _, err := a.app.Pool.Exec(ctx, `UPDATE tokens SET created_at = now() - interval '345 days',
		expires_at = now() + interval '20 days' WHERE id = $1`, tok.ID); err != nil {
		t.Fatal(err)
	}

	// The portal banner's list.
	var me struct{ ExpiringTokens []iam.Token }
	mustDo(t, 200, "GET", nodes[1].url+"/api/v1/auth/me", "", cookieHdr(login(t, nodes[1].url, "owner", userPW), false)).json(t, &me)
	if len(me.ExpiringTokens) != 1 || me.ExpiringTokens[0].Name != "deploy-key" {
		t.Errorf("expiring tokens = %+v", me.ExpiringTokens)
	}

	// Both nodes look for due reminders at once, twice.
	for range 2 {
		for _, n := range nodes {
			if _, _, err := jobs.Enqueue(ctx, n.app.Pool, "tokens.reminders", struct{}{}, jobs.EnqueueOptions{}); err != nil {
				t.Fatal(err)
			}
			n.app.Queue.Kick()
		}
	}
	var msgs []mailpitMessage
	for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		if msgs = mailTo(t, api, to); len(msgs) > 0 {
			break
		}
	}
	if len(msgs) != 1 {
		t.Fatalf("reminders = %d, want 1", len(msgs))
	}
	if want := `Your Stashyard API key "deploy-key" expires in 20 days`; msgs[0].Subject != want {
		t.Errorf("subject = %q, want %q", msgs[0].Subject, want)
	}
	var full struct{ Text string }
	mustDo(t, 200, "GET", api+"/api/v1/message/"+msgs[0].ID, "", nil).json(t, &full)
	for _, want := range []string{"Hello owner,", `"deploy-key"`, "https://registry.example.org/tokens"} {
		if !strings.Contains(full.Text, want) {
			t.Errorf("body lacks %q:\n%s", want, full.Text)
		}
	}

	// Once the jobs settle, still one message, and nothing is due any more.
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); time.Sleep(200 * time.Millisecond) {
		var busy int
		if err := a.app.Pool.QueryRow(ctx, `SELECT count(*) FROM jobs WHERE kind LIKE 'tokens.reminder%' AND state IN ('queued', 'running')`).Scan(&busy); err != nil {
			t.Fatal(err)
		}
		if busy == 0 {
			break
		}
	}
	if n := len(mailTo(t, api, to)); n != 1 {
		t.Errorf("reminders after the jobs finished = %d, want 1", n)
	}
	if due, err := a.app.IAM.DueReminders(ctx); err != nil || len(due) != 0 {
		t.Errorf("due = %v, %v", due, err)
	}
}
