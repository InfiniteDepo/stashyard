// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"syscall"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/remote"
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

// TestErrorWithholdsUpstreamDetails: an upstream failure keeps its OCI code but not its text, which names upstream
// URLs with signed query strings and addresses; the log has it. Client errors keep their message.
func TestErrorWithholdsUpstreamDetails(t *testing.T) {
	for _, c := range []struct {
		err          error
		status       int
		code, marker string
		withheld     bool
	}{
		{fmt.Errorf("%w: giving up after 3 attempts: %w", remote.ErrUpstream, &url.Error{Op: "Get",
			URL: "https://cdn.example.org/blobs/x?sig=SECRET-SIG", Err: errors.New("dial tcp 192.0.2.44:443: refused")}),
			http.StatusBadGateway, "UNAVAILABLE", "sig=SECRET-SIG", true},
		{fmt.Errorf("%w: ecr credentials for example-repo: %w", remote.ErrAuth, errors.New("role/SECRET-ROLE")),
			http.StatusBadGateway, "UNAVAILABLE", "SECRET-ROLE", true},
		{fmt.Errorf("%w: %w", blob.ErrDigestMismatch, &fs.PathError{Op: "open", Path: "/var/lib/stashyard/SECRET-PATH",
			Err: syscall.ENOENT}), http.StatusBadRequest, "DIGEST_INVALID", "SECRET-PATH", true},
		{errors.New("pq: SECRET-PQ"), http.StatusInternalServerError, "UNKNOWN", "SECRET-PQ", true},
		{fmt.Errorf("%w: example-repo is over its 1 GiB quota", quota.ErrExceeded), http.StatusRequestEntityTooLarge,
			"DENIED", "over its 1 GiB quota", false},
	} {
		var logs bytes.Buffer
		w := httptest.NewRecorder()
		writeError(w, &format.Services{Log: slog.New(slog.NewTextHandler(&logs, nil))}, c.err, "")
		leaked := strings.Contains(w.Body.String(), c.marker)
		if w.Code != c.status || !strings.Contains(w.Body.String(), `"`+c.code+`"`) || leaked == c.withheld {
			t.Errorf("%v: %d %s", c.err, w.Code, w.Body)
		}
		if c.withheld && !strings.Contains(logs.String(), c.marker) {
			t.Errorf("%v: the log lacks %q: %s", c.err, c.marker, logs.String())
		}
	}
}
