// SPDX-License-Identifier: Apache-2.0

package mail

import (
	"context"
	"net"
	"net/mail"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestValidate(t *testing.T) {
	for _, tc := range []struct {
		name string
		c    Config
		want string
	}{
		{"disabled", Config{}, ""},
		{"ok", Config{Host: "smtp.example.org", From: "Stashyard <stashyard@example.org>"}, ""},
		{"tls", Config{Host: "smtp.example.org", From: "stashyard@example.org", TLS: "ssl"}, "smtp.tls"},
		{"from", Config{Host: "smtp.example.org"}, "smtp.from"},
		{"port", Config{Host: "smtp.example.org", From: "stashyard@example.org", Port: 70000}, "smtp.port"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			err := tc.c.Validate()
			if (err == nil) != (tc.want == "") || (err != nil && !strings.Contains(err.Error(), tc.want)) {
				t.Errorf("Validate() = %v, want %q", err, tc.want)
			}
		})
	}
	for tls, port := range map[string]int{"": 587, TLSStartTLS: 587, TLSImplicit: 465, TLSNone: 25} {
		s, err := New(Config{Host: "smtp.example.org", From: "stashyard@example.org", TLS: tls})
		if err != nil || s.cfg.Port != port {
			t.Errorf("tls %q: port %d, %v; want %d", tls, s.cfg.Port, err, port)
		}
	}
}

func TestCompose(t *testing.T) {
	s, err := New(Config{Host: "smtp.example.org", From: "Stashyard <stashyard@example.org>"})
	if err != nil {
		t.Fatal(err)
	}
	to, _ := mail.ParseAddress("owner@example.com")
	msg := string(s.compose(to, Message{
		Subject: "Key \"ci\"\r\nBcc: victim@example.com expires — soon",
		Body:    "line one\nline two with a long tail " + strings.Repeat("x", 100) + "\n",
	}, time.Date(2027, 1, 2, 3, 4, 5, 0, time.UTC)))
	head, body, ok := strings.Cut(msg, "\r\n\r\n")
	if !ok {
		t.Fatal("no header/body separator")
	}
	if strings.Contains(head, "\r\nBcc:") {
		t.Errorf("subject added a header:\n%s", head)
	}
	for _, want := range []string{"From: \"Stashyard\" <stashyard@example.org>\r\n", "To: <owner@example.com>\r\n",
		"Subject: =?utf-8?q?", "Date: Sat, 02 Jan 2027 03:04:05 +0000\r\n", "@example.org>\r\n",
		"Content-Transfer-Encoding: quoted-printable\r\n"} {
		if !strings.Contains(head, want) {
			t.Errorf("headers lack %q:\n%s", want, head)
		}
	}
	if !strings.Contains(body, "line one\r\nline two") || strings.Contains(body, strings.Repeat("x", 100)) {
		t.Errorf("body is not quoted-printable with CRLF lines:\n%s", body)
	}
}

// sink returns the test SMTP server (mailpit, test/services/up.sh).
func sink(t *testing.T) (string, int) {
	t.Helper()
	addr := os.Getenv("STASHYARD_TEST_SMTP_ADDR")
	if addr == "" {
		t.Skip("STASHYARD_TEST_SMTP_ADDR not set (see test/services/up.sh)")
	}
	host, p, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatal(err)
	}
	port, _ := strconv.Atoi(p)
	return host, port
}

func TestSend(t *testing.T) {
	host, port := sink(t)
	ctx := context.Background()
	s, err := New(Config{Host: host, Port: port, TLS: TLSNone, From: "Stashyard <stashyard@example.org>"})
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Send(ctx, Message{To: "owner@example.com", Subject: "test", Body: "hello\n"}); err != nil {
		t.Fatal(err)
	}
	if err := s.Send(ctx, Message{To: "not an address", Subject: "test"}); err == nil {
		t.Error("sent to an invalid address")
	}

	// The sink offers no STARTTLS: the default mode refuses to send in the clear.
	s, _ = New(Config{Host: host, Port: port, From: "stashyard@example.org"})
	if err := s.Send(ctx, Message{To: "owner@example.com", Subject: "test"}); err == nil || !strings.Contains(err.Error(), "STARTTLS") {
		t.Errorf("starttls without server support = %v", err)
	}
	// Implicit TLS against a plain server fails the handshake within the timeout.
	s, _ = New(Config{Host: host, Port: port, TLS: TLSImplicit, From: "stashyard@example.org", Timeout: 2 * time.Second})
	if err := s.Send(ctx, Message{To: "owner@example.com", Subject: "test"}); err == nil {
		t.Error("implicit TLS against a plain server succeeded")
	}
	// Nothing listening.
	s, _ = New(Config{Host: "127.0.0.1", Port: 1, TLS: TLSNone, From: "stashyard@example.org"})
	if err := s.Send(ctx, Message{To: "owner@example.com", Subject: "test"}); err == nil {
		t.Error("sent without a server")
	}
}
