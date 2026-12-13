// SPDX-License-Identifier: Apache-2.0

// Package httpx holds small HTTP helpers shared by the API and the format handlers.
package httpx

import (
	"encoding/json"
	"errors"
	"log/slog"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/declarative"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// JSON writes v as JSON with the given status.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrorBody is the JSON body of every error response.
type ErrorBody struct {
	Error string `json:"error"`
}

// Error maps err to an HTTP status and writes it as JSON. Unexpected errors are logged and reported as 500
// without details.
func Error(w http.ResponseWriter, log *slog.Logger, err error) {
	status := Status(err)
	msg := Message(w, log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	JSON(w, status, ErrorBody{Error: msg})
}

// Unavailable is the message of every 503: the database cannot serve requests for now (a failover). The error
// itself, which may name database hosts and addresses, is logged and never sent.
const Unavailable = "service temporarily unavailable; retry shortly"

// RetryAfter is the Retry-After of a 503, in seconds: a failover takes seconds.
const RetryAfter = "2"

// Message returns what a client is told about err, answered with status: err's message for a client error, and a
// fixed one, with err logged, for a server error. A 503 also gets Retry-After. Every error writer, including the
// formats' own, must take its message from here, so that no server error leaks details.
func Message(w http.ResponseWriter, log *slog.Logger, status int, err error) string {
	switch status {
	case http.StatusInternalServerError:
		log.Error("request failed", "err", err)
		return "internal error"
	case http.StatusServiceUnavailable:
		if db.Misconfigured(err) {
			log.Error("request failed: cannot connect to the database (check its address, credentials and certificates)", "err", err)
		} else {
			log.Warn("request failed: database unavailable", "err", err)
		}
		w.Header().Set("Retry-After", RetryAfter)
		return Unavailable
	}
	return err.Error()
}

// Status returns the HTTP status for err.
func Status(err error) int {
	switch {
	case errors.Is(err, auth.ErrUnauthenticated):
		return http.StatusUnauthorized
	case errors.Is(err, auth.ErrForbidden):
		return http.StatusForbidden
	case errors.Is(err, iam.ErrBadPassword), errors.Is(err, iam.ErrLocked):
		return http.StatusUnauthorized
	case errors.Is(err, repo.ErrNotFound), errors.Is(err, artifact.ErrNotFound), errors.Is(err, remote.ErrNotFound),
		errors.Is(err, blob.ErrNotFound), errors.Is(err, iam.ErrNotFound), errors.Is(err, ErrNotFound):
		return http.StatusNotFound
	case errors.Is(err, repo.ErrExists), errors.Is(err, repo.ErrInUse), errors.Is(err, artifact.ErrExists),
		errors.Is(err, iam.ErrExists), errors.Is(err, iam.ErrInUse), errors.Is(err, artifact.ErrHeld), errors.Is(err, repo.ErrHeld),
		errors.Is(err, artifact.ErrInRelease), errors.Is(err, repo.ErrInRelease),
		errors.Is(err, ErrConflict):
		return http.StatusConflict
	case errors.Is(err, repo.ErrInvalid), errors.Is(err, artifact.ErrInvalidPath), errors.Is(err, artifact.ErrInvalidProperty), errors.Is(err, blob.ErrDigestMismatch),
		errors.Is(err, blob.ErrSizeMismatch), errors.Is(err, ErrBadRequest), errors.Is(err, iam.ErrInvalid),
		errors.Is(err, declarative.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, blob.ErrTooLarge), errors.Is(err, quota.ErrExceeded):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrMethod):
		return http.StatusMethodNotAllowed
	case errors.Is(err, remote.ErrUpstream), errors.Is(err, remote.ErrAuth):
		return http.StatusBadGateway
	case db.Unavailable(err): // a failover: clients and proxies retry a 503
		return http.StatusServiceUnavailable
	}
	return http.StatusInternalServerError
}

// Generic client errors.
var (
	ErrBadRequest = errors.New("bad request")
	ErrNotFound   = errors.New("not found")
	ErrConflict   = errors.New("conflict")
	ErrMethod     = errors.New("method not allowed for this repository")
)
