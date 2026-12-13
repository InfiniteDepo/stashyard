// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/jackc/pgx/v5/pgconn"
)

// TestErrorDatabaseUnavailable: a failover error is a 503 UNAVAILABLE with Retry-After, which docker and containerd
// retry, and never names the database.
func TestErrorDatabaseUnavailable(t *testing.T) {
	w := httptest.NewRecorder()
	err := fmt.Errorf("record blob: %w", &pgconn.PgError{Code: "57P01", Message: "terminating connection on 192.0.2.10"})
	writeError(w, &format.Services{Log: slog.New(slog.DiscardHandler)}, err, "")
	if w.Code != http.StatusServiceUnavailable || w.Header().Get("Retry-After") == "" ||
		!strings.Contains(w.Body.String(), `"UNAVAILABLE"`) || strings.Contains(w.Body.String(), "192.0.2.10") {
		t.Errorf("%d, Retry-After %q, %s", w.Code, w.Header().Get("Retry-After"), w.Body)
	}
}
