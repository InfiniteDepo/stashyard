// SPDX-License-Identifier: Apache-2.0

package httpx_test

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestDatabaseUnavailable: errors of a database failover (the server shutting down or gone, the connection lost, a
// read-only server, a lock lost with its session) are answered 503 with Retry-After, so that clients and proxies
// retry, and with a fixed message: the error names database hosts and addresses, which clients must not see.
func TestDatabaseUnavailable(t *testing.T) {
	const secret = "db-a.example.org (192.0.2.10)"
	for _, err := range []error{
		fmt.Errorf("record blob: %w", &pgconn.PgError{Code: "57P01", Message: "terminating connection " + secret}),
		fmt.Errorf("record blob: %w", &pgconn.PgError{Code: "25006", Message: "read-only transaction on " + secret}),
		fmt.Errorf("insert on %s: %w", secret, pgconn.ErrConnClosed),
		fmt.Errorf("publish on %s: %w", secret, db.ErrLockLost),
	} {
		w := httptest.NewRecorder()
		httpx.Error(w, slog.New(slog.DiscardHandler), err)
		var body httpx.ErrorBody
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" || body.Error != httpx.Unavailable {
			t.Errorf("%v: %d, Retry-After %q, %q", err, w.Code, w.Header().Get("Retry-After"), w.Body)
		}
		if strings.Contains(w.Body.String(), "192.0.2.10") {
			t.Errorf("%v: the response names the database: %s", err, w.Body)
		}
	}

	// Other server errors stay 500, and client errors keep their message.
	for err, want := range map[error]int{
		errors.New("disk on fire " + secret):                          http.StatusInternalServerError,
		fmt.Errorf("record blob: %w", &pgconn.PgError{Code: "23505"}): http.StatusInternalServerError,
		fmt.Errorf("%w: a.txt", artifact.ErrExists):                   http.StatusConflict,
	} {
		w := httptest.NewRecorder()
		httpx.Error(w, slog.New(slog.DiscardHandler), err)
		if w.Code != want || w.Header().Get("Retry-After") != "" {
			t.Errorf("%v: %d, Retry-After %q; want %d", err, w.Code, w.Header().Get("Retry-After"), want)
		}
		if want == http.StatusInternalServerError && strings.Contains(w.Body.String(), "192.0.2.10") {
			t.Errorf("%v: the response names the database: %s", err, w.Body)
		}
	}
}

// TestUpstreamRateLimit: a fetch given up on an upstream's rate limit is a 503 with the Retry-After the upstream
// still asks for (whole seconds, rounded up), so that clients back off too, and a fixed message: no upstream detail.
func TestUpstreamRateLimit(t *testing.T) {
	for _, c := range []struct {
		err  error
		want string
	}{
		{&remote.RateLimitError{RetryAfter: 90 * time.Second}, "90"},
		{fmt.Errorf("https://registry.example.org/lib.jar?sig=s3cret: %w", &remote.RateLimitError{RetryAfter: 1500 * time.Millisecond}), "2"},
		{&remote.RateLimitError{}, "1"},
	} {
		w := httptest.NewRecorder()
		httpx.Error(w, slog.New(slog.DiscardHandler), c.err)
		var body httpx.ErrorBody
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") != c.want || !strings.HasPrefix(body.Error, httpx.RateLimited) {
			t.Errorf("%v: %d, Retry-After %q, %q; want 503, %s and the fixed message", c.err, w.Code, w.Header().Get("Retry-After"), w.Body, c.want)
		}
		if strings.Contains(w.Body.String(), "example.org") || strings.Contains(w.Body.String(), "s3cret") {
			t.Errorf("%v: the response leaks the upstream: %s", c.err, w.Body)
		}
	}
}

// fielded is an error of a package httpx imports, naming its field with an ErrorField method (as repo's do).
type fielded struct{ error }

func (fielded) ErrorField() string { return "remote.url" }
func (e fielded) Unwrap() error    { return e.error }

// TestErrorField: a client error names the request field it is about, from WithField or an ErrorField method
// anywhere in its chain, so the portal can show it next to that field; an error about no field, or a server
// error, names none.
func TestErrorField(t *testing.T) {
	invalid := fmt.Errorf("%w: expiresAt must be in the future", httpx.ErrBadRequest)
	for _, c := range []struct {
		err   error
		code  int
		field string
	}{
		{httpx.WithField("expiresAt", invalid), http.StatusBadRequest, "expiresAt"},
		{fmt.Errorf("create: %w", httpx.WithField("expiresAt", invalid)), http.StatusBadRequest, "expiresAt"},
		{fielded{fmt.Errorf("%w: remote.url must be an absolute URL", httpx.ErrBadRequest)}, http.StatusBadRequest, "remote.url"},
		{invalid, http.StatusBadRequest, ""},
		{httpx.WithField("name", errors.New("disk on fire")), http.StatusInternalServerError, ""},
	} {
		w := httptest.NewRecorder()
		httpx.Error(w, slog.New(slog.DiscardHandler), c.err)
		var body map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil {
			t.Fatal(err)
		}
		field, has := body["field"]
		if w.Code != c.code || (c.field == "" && has) || (c.field != "" && field != c.field) {
			t.Errorf("%v: %d %s; want %d with field %q", c.err, w.Code, w.Body, c.code, c.field)
		}
	}
	if httpx.WithField("x", nil) != nil {
		t.Error("WithField(x, nil) is not nil")
	}
}
