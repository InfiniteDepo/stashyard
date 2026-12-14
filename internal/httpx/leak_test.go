// SPDX-License-Identifier: Apache-2.0

package httpx_test

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"reflect"
	"strings"
	"syscall"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/jackc/pgx/v5/pgconn"
)

// leaks are errors whose text must never reach a client: each holds a marker that the response must not contain
// and the log must. They stand for upstream URLs with signed query strings, addresses, paths, database errors and Go
// types.
var leaks = []struct {
	name   string
	err    error
	status int
	marker string
	want   string // the start of the message the client gets
}{
	{"upstream transport error", fmt.Errorf("%w: giving up after 3 attempts: %w", remote.ErrUpstream, &url.Error{
		Op: "Get", URL: "https://cdn.example.org/blobs/x?sig=SECRET-SIG",
		Err: &net.OpError{Op: "dial", Net: "tcp", Addr: &net.TCPAddr{IP: net.ParseIP("192.0.2.44"), Port: 443},
			Err: errors.New("connection refused")}}),
		http.StatusBadGateway, "sig=SECRET-SIG", "upstream error (request ID "},
	{"upstream error as text", fmt.Errorf("%w: another node's fetch failed: pq: SECRET-PQ at /var/lib/stashyard/x",
		remote.ErrUpstream), http.StatusBadGateway, "SECRET-PQ", "upstream error (request ID "},
	{"upstream credentials", fmt.Errorf("%w: ecr credentials for example-repo: %w", remote.ErrAuth,
		errors.New("assume role arn:aws:iam::000000000000:role/SECRET-ROLE")),
		http.StatusBadGateway, "SECRET-ROLE", "upstream rejected the credentials (request ID "},
	{"not found upstream", fmt.Errorf("%w: %w", httpx.ErrNotFound,
		fmt.Errorf("%w: https://mirror.internal.example.org/SECRET-HOST/pkg", remote.ErrNotFound)),
		http.StatusNotFound, "SECRET-HOST", "not found"},
	{"bad request wrapping a path", fmt.Errorf("%w: %w", httpx.ErrBadRequest,
		&fs.PathError{Op: "open", Path: "/var/lib/stashyard/SECRET-PATH", Err: syscall.ENOENT}),
		http.StatusBadRequest, "/var/lib/stashyard/SECRET-PATH", "bad request (request ID "},
	{"conflict wrapping a database error", fmt.Errorf("%w: %w", artifact.ErrExists,
		&pgconn.PgError{Code: "23505", Message: "pq: duplicate key SECRET-DB"}),
		http.StatusConflict, "SECRET-DB", "conflict (request ID "},
	{"unauthenticated wrapping a lookup", fmt.Errorf("%w: %w", auth.ErrUnauthenticated,
		&net.DNSError{Name: "ldap.internal.example.org", Server: "192.0.2.53:53", Err: "SECRET-DNS"}),
		http.StatusUnauthorized, "SECRET-DNS", "unauthorized (request ID "},
	{"server error naming a Go type", &json.UnsupportedTypeError{Type: reflect.TypeFor[chan int]()},
		http.StatusInternalServerError, "chan int", "internal error"},
}

// TestErrorWithholdsInternalDetails: Error, which every API and format error writer goes through, never sends an
// internal or upstream error's text; it logs it with the request ID the client gets.
func TestErrorWithholdsInternalDetails(t *testing.T) {
	for _, c := range leaks {
		t.Run(c.name, func(t *testing.T) {
			var logs bytes.Buffer
			w := httptest.NewRecorder()
			httpx.Error(w, slog.New(slog.NewTextHandler(&logs, &slog.HandlerOptions{Level: slog.LevelDebug})), c.err)
			var body httpx.ErrorBody
			_ = json.Unmarshal(w.Body.Bytes(), &body)
			if w.Code != c.status || !strings.HasPrefix(body.Error, c.want) {
				t.Errorf("%d %q, want %d %q…", w.Code, body.Error, c.status, c.want)
			}
			if strings.Contains(w.Body.String(), c.marker) || strings.Contains(fmt.Sprint(w.Header()), c.marker) {
				t.Errorf("the response holds %q: %v %s", c.marker, w.Header(), w.Body)
			}
			if !strings.Contains(logs.String(), c.marker) {
				t.Errorf("the log lacks %q: %s", c.marker, logs.String())
			}
			if id := w.Header().Get(httpx.RequestIDHeader); strings.Contains(c.want, "request ID") || c.status == 500 {
				if id == "" || !strings.Contains(logs.String(), id) {
					t.Errorf("request ID %q not logged: %s", id, logs.String())
				}
				if strings.Contains(c.want, "request ID") && !strings.Contains(body.Error, id) {
					t.Errorf("request ID %q not in the message %q", id, body.Error)
				}
			}
		})
	}
}

// TestClientMessagesKept: messages written for the client still reach it, from a sentinel or marked Public, even
// in an upstream failure.
func TestClientMessagesKept(t *testing.T) {
	for err, want := range map[error]string{
		fmt.Errorf("%w: invalid version %q", httpx.ErrBadRequest, "1.x"):                                   `bad request: invalid version "1.x"`,
		fmt.Errorf("%w: a.txt", artifact.ErrExists):                                                        "artifact already exists and the repository does not allow overwrites: a.txt",
		fmt.Errorf("%w: %w", remote.ErrUpstream, httpx.Publicf("the upstream index is not signed")):        "the upstream index is not signed",
		fmt.Errorf("context: %w", httpx.Public(fmt.Errorf("%w: state mismatch", auth.ErrUnauthenticated))): "authentication required: state mismatch",
	} {
		w := httptest.NewRecorder()
		httpx.Error(w, slog.New(slog.DiscardHandler), err)
		var body httpx.ErrorBody
		_ = json.Unmarshal(w.Body.Bytes(), &body)
		if body.Error != want {
			t.Errorf("%v: %q, want %q", err, body.Error, want)
		}
	}
}

// TestMessageOtherStatuses: a format's own status (here a 501) withholds an internal error's text just the same.
func TestMessageOtherStatuses(t *testing.T) {
	var logs bytes.Buffer
	w := httptest.NewRecorder()
	err := fmt.Errorf("no locks: %w", &fs.PathError{Op: "stat", Path: "/var/lib/stashyard/SECRET-501", Err: syscall.EACCES})
	msg := httpx.Message(w, slog.New(slog.NewTextHandler(&logs, nil)), http.StatusNotImplemented, err)
	if strings.Contains(msg, "SECRET-501") || !strings.HasPrefix(msg, "not implemented (request ID ") ||
		!strings.Contains(logs.String(), "SECRET-501") {
		t.Errorf("message %q, log %s", msg, logs.String())
	}
}
