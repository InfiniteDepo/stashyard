// SPDX-License-Identifier: Apache-2.0

// Package httpx holds small HTTP helpers shared by the API and the format handlers.
package httpx

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"net"
	"net/http"
	"net/url"
	"os"
	"strconv"
	"strings"
	"syscall"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/declarative"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
	"github.com/jackc/pgx/v5/pgconn"
)

// JSON writes v as JSON with the given status.
func JSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// ErrorBody is the JSON body of every error response.
type ErrorBody struct {
	Error string `json:"error"`
	// Field is the request field a client error is about, as a JSON path such as "remote.url", when the error
	// names one (FieldOf). The portal shows the message next to that field.
	Field string `json:"field,omitempty"`
}

// FieldError is a client error about one field of the request. Packages that httpx imports (and so cannot import
// it) give their errors an ErrorField method instead; FieldOf reads either.
type FieldError struct {
	Field string
	Err   error
}

func (e *FieldError) Error() string { return e.Err.Error() }
func (e *FieldError) Unwrap() error { return e.Err }

// ErrorField returns the field, as FieldOf reads it.
func (e *FieldError) ErrorField() string { return e.Field }

// WithField marks err as being about the request field field (a JSON path, such as "expiresAt").
func WithField(field string, err error) error {
	if err == nil {
		return nil
	}
	return &FieldError{Field: field, Err: err}
}

// FieldOf returns the request field err is about: that of the first error in its chain with an ErrorField
// method, or "".
func FieldOf(err error) string {
	var f interface{ ErrorField() string }
	if errors.As(err, &f) {
		return f.ErrorField()
	}
	return ""
}

// Error maps err to an HTTP status and writes it as JSON. Unexpected errors are logged and reported as 500
// without details. A client error names the request field it is about, if it knows (FieldOf).
func Error(w http.ResponseWriter, log *slog.Logger, err error) {
	status := Status(err)
	msg := Message(w, log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	body := ErrorBody{Error: msg}
	if status >= 400 && status < 500 {
		body.Field = FieldOf(err)
	}
	JSON(w, status, body)
}

// Unavailable is the message of every 503: the database cannot serve requests for now (a failover). The error
// itself, which may name database hosts and addresses, is logged and never sent.
const Unavailable = "service temporarily unavailable; retry shortly"

// RetryAfter is the Retry-After of a 503, in seconds: a failover takes seconds.
const RetryAfter = "2"

// RateLimited is the message of a 503 answered because the upstream of a remote repository rate limits Stashyard
// for longer than the remote waits; Retry-After says when to come back.
const RateLimited = "the upstream is rate limiting requests; retry later"

// Message returns what a client is told about err, answered with status. Every error writer, including the formats'
// own, must take its message from here, so that no error leaks internal details: database errors, file paths,
// storage or upstream addresses and URLs, or Go types.
//
//   - A server error (500, 503) gets a fixed message, with err logged; a 503 also gets Retry-After (for an upstream
//     rate limit, the time the upstream still asks for).
//   - A message marked with Public is sent as is.
//   - An upstream failure (remote.ErrUpstream, remote.ErrAuth) gets a fixed message: the chain holds upstream URLs,
//     addresses, response details and credential errors. A file missing upstream is just "not found".
//   - A client error is sent as is (the sentinels' messages are written for the client), unless its chain holds an
//     internal error (a network, file system or database error), whose text is withheld.
//
// A withheld message is logged with a request ID, which the client gets in the message and in X-Request-Id.
func Message(w http.ResponseWriter, log *slog.Logger, status int, err error) string {
	if rl, ok := errors.AsType[*ratelimit.Error](err); ok {
		w.Header().Set("Retry-After", rl.RetryAfterSeconds())
		return rl.Msg
	}
	switch status {
	case http.StatusInternalServerError:
		log.Error("request failed", "request_id", RequestID(w), "err", err)
		return "internal error"
	case http.StatusServiceUnavailable:
		var rl *remote.RateLimitError
		if errors.As(err, &rl) {
			id := RequestID(w)
			log.Warn("request failed: upstream rate limit", "request_id", id, "err", err)
			w.Header().Set("Retry-After", strconv.Itoa(rl.RetryAfterSeconds()))
			return RateLimited + " (request ID " + id + ")"
		}
		if db.Misconfigured(err) {
			log.Error("request failed: cannot connect to the database (check its address, credentials and certificates)",
				"request_id", RequestID(w), "err", err)
		} else {
			log.Warn("request failed: database unavailable", "request_id", RequestID(w), "err", err)
		}
		w.Header().Set("Retry-After", RetryAfter)
		return Unavailable
	}
	if msg, ok := PublicMessage(err); ok {
		return msg
	}
	var generic string
	switch {
	case errors.Is(err, remote.ErrAuth):
		generic = remote.ErrAuth.Error()
	case errors.Is(err, remote.ErrUpstream) || status == http.StatusBadGateway:
		generic = remote.ErrUpstream.Error()
	case errors.Is(err, remote.ErrNotFound):
		log.Debug("not found upstream", "status", status, "err", err)
		return "not found"
	case internal(err):
		generic = strings.ToLower(http.StatusText(status))
		if generic == "" {
			generic = "request failed"
		}
	default:
		return err.Error()
	}
	id := RequestID(w)
	log.Warn("request failed; details withheld from the client", "status", status, "request_id", id, "err", err)
	return generic + " (request ID " + id + ")"
}

// PublicError is an error whose message is written for the client. See Public.
type PublicError struct{ err error }

func (e *PublicError) Error() string { return e.err.Error() }
func (e *PublicError) Unwrap() error { return e.err }

// Public marks err's message as written for the client, built only from what the client sent or from fixed text,
// so that Message sends it even where it would withhold details. Wrap only what is safe to show anyone.
func Public(err error) error { return &PublicError{err} }

// Publicf is Public(fmt.Errorf(format, args...)).
func Publicf(format string, args ...any) error { return Public(fmt.Errorf(format, args...)) }

// PublicMessage returns the message of the first error marked with Public in err's chain.
func PublicMessage(err error) (string, bool) {
	var p *PublicError
	if errors.As(err, &p) {
		return p.Error(), true
	}
	return "", false
}

// internal reports whether err's chain holds an error of the server's own environment: network, file system,
// system call or database errors name addresses, paths, hosts and queries.
func internal(err error) bool {
	var (
		ne  net.Error // *url.Error, *net.OpError, *net.DNSError and the like
		pe  *fs.PathError
		le  *os.LinkError
		se  *os.SyscallError
		no  syscall.Errno
		pge *pgconn.PgError
	)
	return errors.As(err, &ne) || errors.As(err, &pe) || errors.As(err, &le) || errors.As(err, &se) ||
		errors.As(err, &no) || errors.As(err, &pge)
}

// RequestIDHeader carries the ID under which a failed request's details were logged.
const RequestIDHeader = "X-Request-Id"

// RequestID returns the ID of the request answered on w, setting it on the response if it has none, so that a
// client can quote it and an operator find the logged details. Call it before the header is written.
func RequestID(w http.ResponseWriter) string {
	if id := w.Header().Get(RequestIDHeader); id != "" {
		return id
	}
	b := make([]byte, 8)
	_, _ = rand.Read(b) // crypto/rand.Read never returns an error
	id := hex.EncodeToString(b)
	w.Header().Set(RequestIDHeader, id)
	return id
}

// Status returns the HTTP status for err.
func Status(err error) int {
	if rl, ok := errors.AsType[*ratelimit.Error](err); ok {
		return rl.Status
	}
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
	case errors.Is(err, unpack.ErrTooLarge): // before ErrBadRequest, which formats often wrap around it
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, repo.ErrInvalid), errors.Is(err, artifact.ErrInvalidPath), errors.Is(err, artifact.ErrInvalidProperty), errors.Is(err, blob.ErrDigestMismatch),
		errors.Is(err, blob.ErrSizeMismatch), errors.Is(err, ErrBadRequest), errors.Is(err, iam.ErrInvalid),
		errors.Is(err, declarative.ErrInvalid):
		return http.StatusBadRequest
	case errors.Is(err, blob.ErrTooLarge), errors.Is(err, quota.ErrExceeded), errors.As(err, new(*http.MaxBytesError)):
		return http.StatusRequestEntityTooLarge
	case errors.Is(err, ErrMethod):
		return http.StatusMethodNotAllowed
	case errors.As(err, new(*remote.RateLimitError)): // clients back off on a 503 with Retry-After
		return http.StatusServiceUnavailable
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

// IsHTTPS reports whether publicURL is an https URL, whatever the case of its scheme.
func IsHTTPS(publicURL string) bool {
	u, err := url.Parse(publicURL)
	return err == nil && u.Scheme == "https" // url.Parse lowercases the scheme
}
