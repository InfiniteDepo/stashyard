// SPDX-License-Identifier: Apache-2.0

// Package auth decides, per request, who is calling and what they may do (ADR 0011). Callers authenticate with an
// API key (bearer token, or the password of HTTP basic auth), a portal session cookie, a local username and password
// over basic auth, or the break-glass bootstrap token. Permission targets, groups and per-repository anonymous read
// come from package iam; every check happens in the server, never only in a client.
package auth

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/ratelimit"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Errors.
var (
	ErrUnauthenticated = errors.New("authentication required")
	ErrForbidden       = errors.New("permission denied")
)

// Action is something a caller wants to do to a repository.
type Action = iam.Action

// Actions.
const (
	Read          = iam.Read
	Annotate      = iam.Annotate
	Deploy        = iam.Deploy
	Delete        = iam.Delete
	Manage        = iam.Manage
	ScanException = iam.ScanException
)

// Authorizer checks requests.
type Authorizer interface {
	// Authorize returns nil if the request may perform action on path in the repository. An empty path asks about
	// the repository as a whole (listing it, for example).
	Authorize(r *http.Request, rp *repo.Repository, path string, action Action) error
	// Admin returns nil if the request may change global settings, repositories and access rules.
	Admin(r *http.Request) error
	// Actor names the caller for records such as an artifact's uploader: a username, "bootstrap" or "anonymous".
	Actor(r *http.Request) string
}

// Authentication methods.
const (
	MethodAnonymous = "anonymous"
	MethodToken     = "token"
	MethodSession   = "session"
	MethodPassword  = "password"
	MethodBootstrap = "bootstrap"
)

// Principal is the authenticated caller of a request.
type Principal struct {
	Method string
	User   *iam.User // nil for anonymous and bootstrap
	Groups []int64
	// Token is the API key used, if Method is MethodToken.
	Token *iam.Token
}

// Name returns the actor name used in the audit log.
func (p *Principal) Name() string {
	switch {
	case p.User != nil:
		return p.User.Username
	case p.Method == MethodBootstrap:
		return "bootstrap"
	}
	return "anonymous"
}

// Anonymous reports whether the caller presented no credentials.
func (p *Principal) Anonymous() bool { return p.Method == MethodAnonymous }

// IsAdmin reports whether the caller has global admin rights. A key scoped to repositories or read-only never does,
// even if its owner is an admin.
func (p *Principal) IsAdmin() bool {
	if p.Method == MethodBootstrap {
		return true
	}
	if p.User == nil || !p.User.Admin {
		return false
	}
	return p.Token == nil || (len(p.Token.Repositories) == 0 && !p.Token.ReadOnly)
}

// Options configures a Service.
type Options struct {
	// BootstrapToken is a break-glass admin credential; empty disables it.
	BootstrapToken string
	// TrustProxyHeaders takes the client address from X-Forwarded-For (set by a trusted load balancer).
	TrustProxyHeaders bool
	// Audit receives audit entries; nil disables auditing.
	Audit *audit.Log
	// SessionTTL is the lifetime of portal sessions; SecureCookies marks the session cookie Secure.
	SessionTTL    time.Duration
	SecureCookies bool
	// Directory, if set, checks the passwords of users who are not local (LDAP or Active Directory).
	Directory Directory
	// SSOInactivityLimit, if positive, stops the API keys of SSO and LDAP users the identity provider has not
	// vouched for in this long (iam.User.KeyBlock).
	SSOInactivityLimit time.Duration
	// KeyUse configures how key use is recorded and audited.
	KeyUse KeyUseOptions
	// FailedPasswordsPerMinute and FailedPasswordBurst limit the failed password checks each client address may
	// make (a token bucket); past them its password checks answer 429 until the bucket refills. Zero
	// FailedPasswordsPerMinute turns it off. API keys and sessions are never limited by it.
	FailedPasswordsPerMinute float64
	FailedPasswordBurst      int
	// PasswordChecks caps the password checks (bcrypt, directory binds) running at once on the node; more wait up
	// to PasswordCheckWait, then answer 503. Zero is the number of CPUs.
	PasswordChecks    int
	PasswordCheckWait time.Duration
	// PasswordChecksPerAddress caps the password checks running at once for each client address, so one address
	// cannot take every PasswordChecks place; more wait up to PasswordCheckWait, then answer 429. Zero is no cap.
	PasswordChecksPerAddress int
	// PasswordCacheTTL and PasswordCacheSize bound the credential cache: a successful password check is remembered,
	// as an HMAC in memory, for PasswordCacheTTL, at most PasswordCacheSize at a time. Zero turns it off.
	PasswordCacheTTL  time.Duration
	PasswordCacheSize int
	// ClientIPv6PrefixBits is the IPv6 prefix ClientKey counts as one client; zero is 64.
	ClientIPv6PrefixBits int
	Logger               *slog.Logger
}

// SessionCookie is the name of the portal session cookie.
const SessionCookie = "stashyard_session"

// CSRFHeader must accompany state-changing requests authenticated by the session cookie. Browsers cannot add it to
// cross-site requests without a CORS preflight, which Stashyard never allows.
const CSRFHeader = "X-Stashyard-Request"

// Service is the Authorizer backed by the iam store.
type Service struct {
	store    *iam.Store
	opts     Options
	dirCache *directoryCache
	keyUse   *keyUseTracker
	// failures limits failed password checks per client address; checks caps those running at once.
	failures *ratelimit.Limiter
	// bootstrapFailures limits failed token checks per client address (TokenFailureLimited), apart from failures.
	bootstrapFailures *ratelimit.Limiter
	checks            *ratelimit.Slots
	perIP             *ratelimit.PerKey
	// creds remembers successful password checks; fullChecks counts those not answered from it.
	creds      *credCache
	fullChecks atomic.Int64
	now        func() time.Time
}

// NewService returns a Service.
func NewService(store *iam.Store, opts Options) *Service {
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	if opts.PasswordChecks == 0 {
		opts.PasswordChecks = runtime.NumCPU()
	}
	if opts.ClientIPv6PrefixBits <= 0 {
		opts.ClientIPv6PrefixBits = 64
	}
	if opts.PasswordCheckWait <= 0 {
		opts.PasswordCheckWait = 5 * time.Second
	}
	return &Service{store: store, opts: opts, dirCache: newDirectoryCache(), now: time.Now,
		failures:          ratelimit.New(opts.FailedPasswordsPerMinute/60, opts.FailedPasswordBurst),
		bootstrapFailures: ratelimit.New(opts.FailedPasswordsPerMinute/60, opts.FailedPasswordBurst),
		checks:            ratelimit.NewSlots(opts.PasswordChecks, opts.PasswordCheckWait),
		perIP:             ratelimit.NewPerKey(opts.PasswordChecksPerAddress, opts.PasswordCheckWait),
		creds:             newCredCache(opts.PasswordCacheTTL, opts.PasswordCacheSize),
		keyUse:            newKeyUseTracker(opts.KeyUse, store, opts.Audit, opts.Logger.Debug)}
}

type memoKey struct{}

type memo struct {
	once sync.Once
	p    *Principal
	err  error
}

// Middleware resolves each request's principal at most once, however many checks the handler makes.
func (s *Service) Middleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		next.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), memoKey{}, &memo{})))
	})
}

// Principal returns the caller of r. Invalid credentials are an error (ErrUnauthenticated), not anonymous access.
func (s *Service) Principal(r *http.Request) (*Principal, error) {
	if m, ok := r.Context().Value(memoKey{}).(*memo); ok {
		m.once.Do(func() { m.p, m.err = s.resolve(r) })
		return m.p, m.err
	}
	return s.resolve(r)
}

func unauthenticated(msg string) error { return fmt.Errorf("%w: %s", ErrUnauthenticated, msg) }

func (s *Service) resolve(r *http.Request) (*Principal, error) {
	ctx := r.Context()
	h := r.Header.Get("Authorization")
	var secret, username string
	switch {
	case strings.HasPrefix(h, "Bearer "):
		secret = strings.TrimSpace(strings.TrimPrefix(h, "Bearer "))
	case h != "" && !strings.ContainsAny(h, " \t"):
		secret = h // a bare API key, as gem push and cargo send it; only keys are accepted this way, not passwords
	case h != "":
		u, pw, ok := r.BasicAuth()
		if !ok {
			return nil, unauthenticated("unsupported Authorization header")
		}
		username, secret = u, pw
	default:
		if c, err := r.Cookie(SessionCookie); err == nil && c.Value != "" {
			return s.resolveSession(r, c.Value)
		}
		return &Principal{Method: MethodAnonymous}, nil
	}
	if secret == "" {
		return nil, unauthenticated("empty credentials")
	}
	// Hardening: a bearer secret that is no key of any kind can only be the bootstrap token. Those checks count
	// against the client's budget of failed token checks (TokenFailureLimited), which is separate from its password
	// budget, and are refused past it.
	bootstrapCandidate := s.opts.BootstrapToken != "" && username == "" && !hasKeyPrefix(secret)
	if bootstrapCandidate {
		if err := s.TokenFailureLimited(r); err != nil {
			return nil, err
		}
	}
	if s.opts.BootstrapToken != "" && subtle.ConstantTimeCompare([]byte(secret), []byte(s.opts.BootstrapToken)) == 1 {
		return &Principal{Method: MethodBootstrap}, nil
	}
	if bootstrapCandidate {
		s.ChargeTokenFailure(r)
		return nil, unauthenticated("invalid credentials")
	}
	if strings.HasPrefix(secret, iam.SCIMTokenPrefix) {
		// SCIM tokens provision users through /scim/v2 (package scim), which checks them itself; they are no
		// credential anywhere else.
		return nil, unauthenticated("SCIM tokens are accepted only by /scim/v2")
	}
	if strings.HasPrefix(secret, iam.ReplicationKeyPrefix) {
		// Replication keys serve peer sites at /api/replication/v1 (package replication), which checks them itself;
		// they are no credential anywhere else.
		return nil, unauthenticated("replication keys are accepted only by /api/replication/v1")
	}
	if strings.HasPrefix(secret, iam.TokenPrefix) {
		t, u, err := s.store.ResolveToken(ctx, secret)
		if errors.Is(err, iam.ErrNotFound) {
			return nil, unauthenticated("invalid or expired API key")
		}
		if err != nil {
			return nil, err
		}
		if u.Disabled {
			return nil, unauthenticated("the key's owner is disabled")
		}
		if why := u.KeyBlock(s.opts.SSOInactivityLimit, time.Now()); why != "" {
			return nil, unauthenticated(why)
		}
		groups, err := s.store.GroupIDs(ctx, u.ID)
		if err != nil {
			return nil, err
		}
		if use := s.keyUse.observe(t, u.Username, s.ClientIP(r)); use != nil {
			go func() { //nolint:gosec // G118: recording use must outlive the request.
				tctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
				defer cancel()
				s.keyUse.record(tctx, use)
			}()
		}
		return &Principal{Method: MethodToken, User: u, Groups: groups, Token: t}, nil
	}
	if username == "" {
		return nil, unauthenticated("invalid credentials")
	}
	u, method, err := s.CheckPassword(ctx, s.ClientIP(r), username, secret)
	if errors.Is(err, iam.ErrBadPassword) || errors.Is(err, iam.ErrLocked) {
		if s.opts.Audit != nil {
			name := audit.Trim(username)
			s.opts.Audit.Record(ctx, audit.Entry{Actor: name, Action: "login", Target: name, IP: s.ClientIP(r),
				Success: false, Details: map[string]any{"method": "basic", "error": err.Error()}})
		}
		if errors.Is(err, iam.ErrLocked) {
			s.opts.Logger.Info("sign-in refused: account locked", "user", audit.Trim(username), "ip", s.ClientIP(r))
		}
		// The client sees the same answer for a locked account as for a wrong password; the audit log has which.
		return nil, unauthenticated(iam.ErrBadPassword.Error())
	}
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, unauthenticated("account disabled")
	}
	groups, err := s.store.GroupIDs(ctx, u.ID)
	if err != nil {
		return nil, err
	}
	return &Principal{Method: method, User: u, Groups: groups}, nil
}

func (s *Service) resolveSession(r *http.Request, secret string) (*Principal, error) {
	u, err := s.store.ResolveSession(r.Context(), secret)
	if errors.Is(err, iam.ErrNotFound) {
		return nil, unauthenticated("session expired; sign in again")
	}
	if err != nil {
		return nil, err
	}
	if u.Disabled {
		return nil, unauthenticated("account disabled")
	}
	if r.Method != http.MethodGet && r.Method != http.MethodHead && r.Method != http.MethodOptions && r.Header.Get(CSRFHeader) == "" {
		return nil, fmt.Errorf("%w: browser requests that change state need the %s header", ErrForbidden, CSRFHeader)
	}
	groups, err := s.store.GroupIDs(r.Context(), u.ID)
	if err != nil {
		return nil, err
	}
	return &Principal{Method: MethodSession, User: u, Groups: groups}, nil
}

// Authenticated returns the caller, or ErrUnauthenticated for anonymous requests.
func (s *Service) Authenticated(r *http.Request) (*Principal, error) {
	p, err := s.Principal(r)
	if err != nil {
		return nil, err
	}
	if p.Anonymous() {
		return nil, ErrUnauthenticated
	}
	return p, nil
}

// Admin implements Authorizer.
func (s *Service) Admin(r *http.Request) error {
	p, err := s.Authenticated(r)
	if err != nil {
		return err
	}
	if !p.IsAdmin() {
		return fmt.Errorf("%w: admin rights required", ErrForbidden)
	}
	return nil
}

// Authorize implements Authorizer.
func (s *Service) Authorize(r *http.Request, rp *repo.Repository, path string, action Action) error {
	p, err := s.Principal(r)
	if err != nil {
		return err
	}
	ok, err := s.Allowed(r.Context(), p, rp, path, action)
	if err != nil {
		return err
	}
	if ok {
		return ReplicaWrite(rp, action)
	}
	if p.Anonymous() {
		return ErrUnauthenticated
	}
	return fmt.Errorf("%w: %s on %s", ErrForbidden, action, rp.Name)
}

// AuthorizeEverywhere is Authorize for an action on the repository as a whole: a grant limited to some paths does
// not suffice. Settings that affect every path, such as cleanup and trash, need it.
func (s *Service) AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action Action) error {
	p, err := s.Principal(r)
	if err != nil {
		return err
	}
	ok, err := s.AllowedEverywhere(r.Context(), p, rp, action)
	if err != nil {
		return err
	}
	if !ok {
		if p.Anonymous() {
			return ErrUnauthenticated
		}
		return fmt.Errorf("%w: %s on all of %s", ErrForbidden, action, rp.Name)
	}
	return ReplicaWrite(rp, action)
}

// AuthorizeEverywhereWith is AuthorizeEverywhere through an Authorizer, for handlers that hold the interface. An
// Authorizer that cannot check a whole repository needs an admin, so a path-limited grant never suffices.
func AuthorizeEverywhereWith(a Authorizer, r *http.Request, rp *repo.Repository, action Action) error {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action Action) error
	}
	if e, ok := a.(everywhere); ok {
		return e.AuthorizeEverywhere(r, rp, action)
	}
	return a.Admin(r)
}

// AuthorizeBuild returns nil if the request may perform action on builds named name (ADR 0022). It is checked in
// addition to the permissions on a build's artifacts, never instead of them.
func (s *Service) AuthorizeBuild(r *http.Request, name string, action Action) error {
	p, err := s.Principal(r)
	if err != nil {
		return err
	}
	ok, err := s.BuildAllowed(r.Context(), p, name, action)
	if err != nil {
		return err
	}
	if ok {
		return nil
	}
	if p.Anonymous() {
		return ErrUnauthenticated
	}
	return fmt.Errorf("%w: %s on build %s", ErrForbidden, action, name)
}

// BuildAllowed reports whether p may perform action on builds named name. Anonymous callers may not; a read-only
// key may only read; a key's repository scope does not limit build names, which are not repositories.
func (s *Service) BuildAllowed(ctx context.Context, p *Principal, name string, action Action) (bool, error) {
	if p.Token != nil && p.Token.ReadOnly && action != Read {
		return false, nil
	}
	if p.User == nil {
		return p.Method == MethodBootstrap, nil
	}
	if p.User.Admin {
		return true, nil
	}
	pol, err := s.store.Policy(ctx)
	if err != nil {
		return false, err
	}
	return pol.BuildAllowed(iam.Subject{UserID: p.User.ID, GroupIDs: p.Groups}, name, action), nil
}

// ReplicaWrite refuses a change to a replica's content (ADR 0018): only its home site accepts writes, so uploads,
// deletes and annotations are refused with the home named. A home fenced for a promotion refuses them too. Reads, and
// managing what stays each site's own (a legal hold, cleanup settings), are allowed.
func ReplicaWrite(rp *repo.Repository, action Action) error {
	if action != Deploy && action != Delete && action != Annotate {
		return nil
	}
	if rp.Fenced() && !rp.IsReplica() {
		return fmt.Errorf("%w: repository %s is fenced (read-only) while a replica at another site is promoted to "+
			"be its home; write to the new home", ErrForbidden, rp.Name)
	}
	if !rp.IsReplica() {
		return nil
	}
	rc := rp.Local.Replica
	return fmt.Errorf("%w: repository %s is a read-only replica of repository %s at peer site %s; write to it there",
		ErrForbidden, rp.Name, rc.HomeRepository(rp.Name), rc.Peer)
}

// AllowedEverywhere reports whether p may perform action on every path in rp, so a listing needs no per-path checks.
// False does not mean p may do nothing: path-limited grants still need Allowed.
func (s *Service) AllowedEverywhere(ctx context.Context, p *Principal, rp *repo.Repository, action Action) (bool, error) {
	return s.decide(ctx, p, rp, action, func(pol *iam.Policy, sub iam.Subject) bool {
		return pol.AllowedEverywhere(sub, rp.Name, action)
	})
}

// Allowed reports whether p may perform action on path in rp.
func (s *Service) Allowed(ctx context.Context, p *Principal, rp *repo.Repository, path string, action Action) (bool, error) {
	return s.decide(ctx, p, rp, action, func(pol *iam.Policy, sub iam.Subject) bool {
		return pol.Allowed(sub, rp.Name, path, action)
	})
}

// decide applies the token scope, anonymous read and admin rules, then asks the permission policy.
func (s *Service) decide(ctx context.Context, p *Principal, rp *repo.Repository, action Action,
	policy func(*iam.Policy, iam.Subject) bool) (bool, error) {
	if t := p.Token; t != nil {
		if len(t.Repositories) > 0 && !iam.MatchRepo(t.Repositories, rp.Name) {
			return false, nil
		}
		if t.ReadOnly && action != Read {
			return false, nil
		}
	}
	if action == Read && rp.AnonymousRead {
		return true, nil
	}
	if p.User == nil {
		return p.Method == MethodBootstrap, nil
	}
	if p.IsAdmin() || (p.User.Admin && p.Token != nil) {
		// An admin's scoped key keeps full rights within its scope.
		return true, nil
	}
	pol, err := s.store.Policy(ctx)
	if err != nil {
		return false, err
	}
	return policy(pol, iam.Subject{UserID: p.User.ID, GroupIDs: p.Groups}), nil
}

// ClientIP returns the client address of r.
func (s *Service) ClientIP(r *http.Request) string {
	if s.opts.TrustProxyHeaders {
		// The rightmost entry is the one the trusted load balancer appended; anything left of it came from the
		// client and can be forged. A client can send the header too, so the entries span every line of it: the
		// balancer's is on the last.
		if lines := r.Header.Values("X-Forwarded-For"); len(lines) > 0 {
			xff := lines[len(lines)-1]
			last := xff[strings.LastIndex(xff, ",")+1:]
			if ip := net.ParseIP(strings.TrimSpace(last)); ip != nil {
				return ip.String()
			}
		}
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		return r.RemoteAddr
	}
	return host
}

// ClientKey returns the key the per-address limits count r's client under: its address, or for IPv6 the address's
// ClientIPv6PrefixBits prefix.
func (s *Service) ClientKey(r *http.Request) string {
	return ratelimit.Key(s.ClientIP(r), s.opts.ClientIPv6PrefixBits)
}

// hasKeyPrefix reports whether secret has the prefix of an API key, SCIM token or replication key.
func hasKeyPrefix(secret string) bool {
	return strings.HasPrefix(secret, iam.TokenPrefix) || strings.HasPrefix(secret, iam.SCIMTokenPrefix) ||
		strings.HasPrefix(secret, iam.ReplicationKeyPrefix)
}

// TokenFailureLimited returns a 429 error when the client of r has used up its budget of failed token checks
// (bootstrap token guesses and CI tokens that do not verify), nil otherwise. The budget has the rates of the
// password budget (Options.FailedPasswordsPerMinute and FailedPasswordBurst) but is kept apart from it, so junk
// tokens from an address never stop its password sign-ins, nor failed passwords its tokens.
func (s *Service) TokenFailureLimited(r *http.Request) error {
	if ok, wait := s.bootstrapFailures.Check(s.ClientKey(r)); !ok {
		return &ratelimit.Error{Status: http.StatusTooManyRequests, RetryAfter: wait,
			Msg: "too many failed token checks from this address; retry later"}
	}
	return nil
}

// ChargeTokenFailure counts a failed token check against the budget of r's client.
func (s *Service) ChargeTokenFailure(r *http.Request) { s.bootstrapFailures.Charge(s.ClientKey(r)) }

// Auditor records actions in the audit log on behalf of a request's caller.
type Auditor interface {
	Audit(r *http.Request, action, target string, success bool, details map[string]any)
}

// Actor implements Authorizer.
func (s *Service) Actor(r *http.Request) string {
	if p, err := s.Principal(r); err == nil {
		return p.Name()
	}
	return "anonymous"
}

// Audit implements Auditor.
func (s *Service) Audit(r *http.Request, action, target string, success bool, details map[string]any) {
	if s.opts.Audit == nil {
		return
	}
	actor := "anonymous"
	if p, err := s.Principal(r); err == nil {
		actor = p.Name()
		if p.Token != nil {
			if details == nil {
				details = map[string]any{}
			}
			details["token"] = p.Token.ID
		}
	}
	s.opts.Audit.Record(r.Context(), audit.Entry{Actor: actor, Action: action, Target: target, IP: s.ClientIP(r),
		Success: success, Details: details})
}

// StartSession signs u in: it creates a portal session and sets the session cookie.
func (s *Service) StartSession(w http.ResponseWriter, r *http.Request, u *iam.User, _ string) error {
	secret, exp, err := s.store.CreateSession(r.Context(), u.ID, s.opts.SessionTTL, s.ClientIP(r), r.UserAgent())
	if err != nil {
		return err
	}
	if err := s.store.RecordLogin(r.Context(), u.ID); err != nil {
		return err
	}
	// Secure whenever the public URL or the request is https; plain http is only for local evaluation.
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: secret, Path: "/", Expires: exp, HttpOnly: true, //nolint:gosec // G124: see above.
		Secure: s.opts.SecureCookies || r.TLS != nil, SameSite: http.SameSiteLaxMode})
	return nil
}

// ClearSessionCookie removes the session cookie from the browser.
func (s *Service) ClearSessionCookie(w http.ResponseWriter, r *http.Request) {
	http.SetCookie(w, &http.Cookie{Name: SessionCookie, Value: "", Path: "/", MaxAge: -1, HttpOnly: true, //nolint:gosec // G124: deletes the cookie.
		Secure: s.opts.SecureCookies || r.TLS != nil, SameSite: http.SameSiteLaxMode})
}
