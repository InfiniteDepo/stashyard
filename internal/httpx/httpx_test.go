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

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/httpx"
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
