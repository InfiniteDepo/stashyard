// SPDX-License-Identifier: Apache-2.0

package sso

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"github.com/jackc/pgx/v5/pgconn"
)

// TestFailWithholdsDetails: a failed sign-in, answered to a caller who is not signed in, shows only messages written
// for the client; the identity provider's answers and addresses and database errors go to the log, with the request
// ID the client gets.
func TestFailWithholdsDetails(t *testing.T) {
	for _, c := range []struct {
		err          error
		marker, want string
	}{
		{fmt.Errorf("exchange code: %w", &url.Error{Op: "Post", URL: "https://idp.example.org/token?client_secret=SECRET-IDP",
			Err: errors.New("dial tcp 192.0.2.80:443: refused")}), "SECRET-IDP", "sign-in failed (request ID "},
		{fmt.Errorf("upsert user: %w", &pgconn.PgError{Code: "23505", Message: "pq: SECRET-DB"}), "SECRET-DB",
			"sign-in failed (request ID "},
		{fmt.Errorf("invalid response: %w", errors.New("signature on /var/lib/stashyard/SECRET-SAML does not verify")),
			"SECRET-SAML", "sign-in failed (request ID "},
		{fmt.Errorf("wrapped: %w", fmt.Errorf("%w: %w", errNotAllowed, errors.New("SECRET-NONE"))), "SECRET-NONE",
			"sign-in failed (request ID "},
	} {
		var logs bytes.Buffer
		var audited string
		s := &SSO{opts: Options{Logger: slog.New(slog.NewTextHandler(&logs, nil)),
			Audit: func(_ *http.Request, _, _, _ string, _ bool, d map[string]any) { audited = fmt.Sprint(d) }}}
		w := httptest.NewRecorder()
		s.fail(w, httptest.NewRequest(http.MethodGet, "/", nil), "oidc:example", "", c.err)
		id := w.Header().Get("X-Request-Id")
		if w.Code != http.StatusUnauthorized || strings.Contains(w.Body.String(), c.marker) ||
			!strings.Contains(w.Body.String(), c.want+id+")") {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
		if id == "" || !strings.Contains(logs.String(), c.marker) || !strings.Contains(logs.String(), id) ||
			!strings.Contains(audited, c.marker) {
			t.Errorf("%v: log %s, audit %s", c.err, logs.String(), audited)
		}
	}

	// Messages written for the client are shown.
	s := &SSO{opts: Options{Logger: slog.New(slog.DiscardHandler), Audit: func(*http.Request, string, string, string, bool, map[string]any) {}}}
	w := httptest.NewRecorder()
	r := httptest.NewRequest(http.MethodGet, "/", nil)
	_, err := s.takeState(w, r, "oidc:example")
	s.fail(w, r, "oidc:example", "", fmt.Errorf("callback: %w", err))
	if !strings.Contains(w.Body.String(), "sign-in failed: login state cookie missing; start the login again from Stashyard") {
		t.Errorf("missing cookie: %s", w.Body)
	}
}
