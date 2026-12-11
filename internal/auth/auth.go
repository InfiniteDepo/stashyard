// SPDX-License-Identifier: Apache-2.0

// Package auth decides who may do what. This first version is a bootstrap authorizer: anonymous read, and a
// single admin token for writes and administration. Users, groups, permission targets, API keys and SSO replace
// it in the authentication and access area of phase 1.
package auth

import (
	"crypto/subtle"
	"errors"
	"net/http"
	"strings"

	"github.com/infinitedepo/stashyard/internal/repo"
)

// Errors.
var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrForbidden       = errors.New("permission denied")
)

// Action is something a caller wants to do to a repository.
type Action string

// Actions.
const (
	Read   Action = "read"
	Deploy Action = "deploy"
	Delete Action = "delete"
)

// Authorizer checks requests. Every check happens in the server, never only in a client.
type Authorizer interface {
	// Authorize returns nil if the request may perform action on the repository.
	Authorize(r *http.Request, rp *repo.Repository, action Action) error
	// Admin returns nil if the request may change global settings and repositories.
	Admin(r *http.Request) error
}

// Bootstrap allows anonymous reads and requires the bootstrap token for everything else. With an empty token,
// nothing but reads is possible.
type Bootstrap struct {
	Token string
}

// Authorize implements Authorizer.
func (b Bootstrap) Authorize(r *http.Request, _ *repo.Repository, action Action) error {
	if action == Read {
		return nil
	}
	return b.Admin(r)
}

// Admin implements Authorizer.
func (b Bootstrap) Admin(r *http.Request) error {
	got := Credential(r)
	if got == "" {
		return ErrUnauthenticated
	}
	if b.Token == "" || subtle.ConstantTimeCompare([]byte(got), []byte(b.Token)) != 1 {
		return ErrForbidden
	}
	return nil
}

// Credential returns the secret a client presented: a bearer token, or the password of HTTP basic auth (so
// "curl -u admin:<token>" and package managers that only speak basic auth work).
func Credential(r *http.Request) string {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		return strings.TrimSpace(t)
	}
	if _, pw, ok := r.BasicAuth(); ok {
		return pw
	}
	return ""
}
