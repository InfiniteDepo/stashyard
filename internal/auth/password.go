// SPDX-License-Identifier: Apache-2.0

package auth

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
)

// Directory checks passwords against an external directory (LDAP or Active Directory).
type Directory interface {
	// Authenticate returns the user with their directory groups, or an error wrapping iam.ErrBadPassword for an
	// unknown user or a wrong password.
	Authenticate(ctx context.Context, username, password string) (iam.ExternalIdentity, error)
}

// ldapSource is the user source of directory users (iam.ExternalIdentity.Source).
const ldapSource = "ldap"

// MethodLDAP marks sign-ins and requests authenticated by the directory.
const MethodLDAP = "ldap"

// directoryCacheTTL is how long a successful directory sign-in is reused for the same username and password.
// Package clients that send a password on every request (npm, Maven, pip) would otherwise bind to the directory
// for each one. The user is still read from the database each time, so disabling them takes effect at once.
const directoryCacheTTL = time.Minute

type directoryCache struct {
	key     []byte
	mu      sync.Mutex
	entries map[[32]byte]cached
}

type cached struct {
	userID  int64
	expires time.Time
}

func newDirectoryCache() *directoryCache {
	k := make([]byte, 32)
	_, _ = rand.Read(k) // crypto/rand.Read never returns an error
	return &directoryCache{key: k, entries: map[[32]byte]cached{}}
}

// id derives the cache key; only a keyed hash of the credentials is kept in memory.
func (c *directoryCache) id(username, password string) [32]byte {
	m := hmac.New(sha256.New, c.key)
	m.Write([]byte(username + "\x00" + password))
	var out [32]byte
	copy(out[:], m.Sum(nil))
	return out
}

func (c *directoryCache) get(k [32]byte, now time.Time) (int64, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.entries[k]
	if !ok || now.After(e.expires) {
		delete(c.entries, k)
		return 0, false
	}
	return e.userID, true
}

func (c *directoryCache) put(k [32]byte, userID int64, now time.Time) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.entries) > 10000 {
		for key, e := range c.entries {
			if now.After(e.expires) {
				delete(c.entries, key)
			}
		}
	}
	c.entries[k] = cached{userID: userID, expires: now.Add(directoryCacheTTL)}
}

// HasDirectory reports whether directory accounts can sign in with a password.
func (s *Service) HasDirectory() bool { return s.opts.Directory != nil }

// CheckPassword signs a user in with a username and password, and returns the method used: MethodPassword for
// local users, MethodLDAP for directory users. A local user is checked against their local password only; anyone
// else is checked against the directory, if one is configured, and created or refreshed (profile and directory
// groups) on success. Wrong credentials return an error wrapping iam.ErrBadPassword or iam.ErrLocked.
//
// Hardening: each check costs real CPU (bcrypt) or a directory bind, whether the user exists or not. Each client
// (ip, keyed by ClientIPv6PrefixBits for IPv6) has a budget of failed checks; past it, its checks are refused before
// any work (429). Checks that succeed cost nothing from it. A client's checks running at once are capped (waiting
// briefly for a place, then 429), which also bounds how far checks sent at once can overshoot the budget before
// they are charged; and the node's are capped (503 past a short wait), so sign-in attempts cannot take the node's
// CPU from everything else.
func (s *Service) CheckPassword(ctx context.Context, ip, username, password string) (*iam.User, string, error) {
	key := ratelimit.Key(ip, s.opts.ClientIPv6PrefixBits)
	limited := func() error {
		if ok, wait := s.failures.Check(key); !ok {
			return &ratelimit.Error{Status: http.StatusTooManyRequests, RetryAfter: wait,
				Msg: "too many failed sign-ins from this address; retry later"}
		}
		return nil
	}
	if err := limited(); err != nil {
		return nil, "", err
	}
	// After the failure budget, so a client past it learns nothing from the cache either.
	if u, method, ok := s.cachedPassword(ctx, username, password); ok {
		return u, method, nil
	}
	finish, running := s.creds.lead(username, password)
	if running != nil { // the same credentials are being checked: wait for that, then use its result if it passed
		select {
		case <-running:
		case <-ctx.Done():
			return nil, "", ctx.Err()
		}
		if u, method, ok := s.cachedPassword(ctx, username, password); ok {
			return u, method, nil
		}
		finish = func() {}
	}
	defer finish()
	done, err := s.perIP.Acquire(ctx, key, "too many sign-ins at once from this address; retry later")
	if err != nil {
		return nil, "", err
	}
	defer done()
	if err := limited(); err != nil { // checks this one waited behind may have used up the budget
		return nil, "", err
	}
	release, err := s.checks.Acquire(ctx, "sign-ins")
	if err != nil {
		return nil, "", err
	}
	defer release()
	s.fullChecks.Add(1)
	u, method, err := s.checkPassword(ctx, username, password)
	if errors.Is(err, iam.ErrBadPassword) || errors.Is(err, iam.ErrLocked) {
		s.failures.Charge(key)
	}
	if err == nil && !u.Disabled {
		s.creds.put(username, password, u.ID, method, u.CredentialVersion())
	}
	return u, method, err
}

// cachedPassword answers a password check from the credential cache. A hit still loads the user, and counts only if
// they still exist under that name, are not disabled or locked, and have the same password as when it was checked;
// anything else drops the entry and checks the password in full. LDAP users' directory passwords are not visible
// here, so a change in the directory takes effect at the latest when the entry expires.
func (s *Service) cachedPassword(ctx context.Context, username, password string) (*iam.User, string, bool) {
	e, ok := s.creds.get(username, password)
	if !ok {
		return nil, "", false
	}
	u, locked, err := s.store.LoginState(ctx, e.userID)
	if err != nil || locked || u.Disabled || !strings.EqualFold(u.Username, username) ||
		u.CredentialVersion() != e.version {
		s.creds.remove(username, password)
		return nil, "", false
	}
	return u, e.method, true
}

// ForgetPasswords drops every remembered password check; every node calls it when users change (iam.Topic).
func (s *Service) ForgetPasswords() { s.creds.clear() }

func (s *Service) checkPassword(ctx context.Context, username, password string) (*iam.User, string, error) {
	if s.opts.Directory == nil {
		u, err := s.store.CheckPassword(ctx, username, password)
		return u, MethodPassword, err
	}
	existing, err := s.store.GetUser(ctx, username)
	switch {
	case err == nil && existing.Source == iam.SourceLocal:
		u, err := s.store.CheckPassword(ctx, username, password)
		return u, MethodPassword, err
	case err == nil && existing.Source != ldapSource:
		// A single sign-on user has no password here, and the directory must not take over their name.
		return nil, "", iam.ErrBadPassword
	case err != nil && !errors.Is(err, iam.ErrNotFound):
		return nil, "", err
	}
	k := s.dirCache.id(username, password)
	if id, ok := s.dirCache.get(k, time.Now()); ok {
		if u, err := s.store.GetUserByID(ctx, id); err == nil {
			return u, MethodLDAP, nil
		}
	}
	ident, err := s.opts.Directory.Authenticate(ctx, username, password)
	if err != nil {
		if errors.Is(err, iam.ErrBadPassword) {
			return nil, "", err
		}
		return nil, "", fmt.Errorf("directory sign-in: %w", err)
	}
	u, err := s.store.UpsertExternalUser(ctx, ident)
	if err != nil {
		return nil, "", err
	}
	s.dirCache.put(k, u.ID, time.Now())
	return u, MethodLDAP, nil
}
