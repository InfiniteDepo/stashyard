// SPDX-License-Identifier: Apache-2.0

package auth_test

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/db/dbtest"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const pw = "correct horse battery"

var pol = iam.TokenPolicy{MaxLifetime: 24 * time.Hour, DefaultLifetime: time.Hour}

type fixture struct {
	svc   *auth.Service
	store *iam.Store
	log   *audit.Log
}

func setup(t *testing.T) fixture {
	t.Helper()
	pool := dbtest.New(t)
	store := iam.NewStore(pool, nil)
	log := audit.New(pool, nil)
	return fixture{
		svc:   auth.NewService(store, auth.Options{BootstrapToken: "break-glass-token", Audit: log, SessionTTL: time.Hour, TrustProxyHeaders: true}),
		store: store, log: log,
	}
}

func req(method string, hdr ...string) *http.Request {
	r := httptest.NewRequest(method, "/", nil)
	for i := 0; i+1 < len(hdr); i += 2 {
		r.Header.Set(hdr[i], hdr[i+1])
	}
	return r
}

func bearer(s string) []string { return []string{"Authorization", "Bearer " + s} }

func TestAuthorize(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	s := f.store
	dev, _ := s.CreateUser(ctx, iam.NewUser{Username: "dev", Password: pw})
	admin, _ := s.CreateUser(ctx, iam.NewUser{Username: "root", Password: pw, Admin: true})
	if _, err := s.CreateTarget(ctx, &iam.Target{Name: "libs", Repositories: []string{"libs"},
		Grants: []iam.Grant{{User: "dev", Actions: []iam.Action{iam.Deploy}}}}); err != nil {
		t.Fatal(err)
	}
	libs := &repo.Repository{Name: "libs"}
	public := &repo.Repository{Name: "public", AnonymousRead: true}
	private := &repo.Repository{Name: "private"}

	devKey, _, _ := s.CreateToken(ctx, dev.ID, iam.NewToken{Name: "k"}, pol, "api")
	roKey, _, _ := s.CreateToken(ctx, dev.ID, iam.NewToken{Name: "ro", ReadOnly: true}, pol, "api")
	adminKey, _, _ := s.CreateToken(ctx, admin.ID, iam.NewToken{Name: "a"}, pol, "api")
	scopedAdmin, _, _ := s.CreateToken(ctx, admin.ID, iam.NewToken{Name: "s", Repositories: []string{"public"}}, pol, "api")

	basic := func(u, p string) *http.Request { r := req("PUT"); r.SetBasicAuth(u, p); return r }
	// A failed basic-auth password is audited.
	if err := f.svc.Authorize(basic("dev", "wrong password"), libs, "", auth.Read); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("wrong password: %v", err)
	}
	if es, err := f.log.List(ctx, audit.Filter{Actor: "dev", Action: "login"}); err != nil || len(es) != 1 || es[0].Success ||
		es[0].Details["method"] != "basic" {
		t.Errorf("failed basic login audit = %+v, %v", es, err)
	}
	cases := []struct {
		name   string
		r      *http.Request
		rp     *repo.Repository
		action auth.Action
		want   error
	}{
		{"anonymous read public", req("GET"), public, auth.Read, nil},
		{"anonymous read private", req("GET"), private, auth.Read, auth.ErrUnauthenticated},
		{"anonymous deploy public", req("PUT"), public, auth.Deploy, auth.ErrUnauthenticated},
		{"key deploy", req("PUT", bearer(devKey)...), libs, auth.Deploy, nil},
		{"key delete", req("DELETE", bearer(devKey)...), libs, auth.Delete, auth.ErrForbidden},
		{"key other repo", req("GET", bearer(devKey)...), private, auth.Read, auth.ErrForbidden},
		{"key reads public", req("GET", bearer(devKey)...), public, auth.Read, nil},
		{"read-only key deploy", req("PUT", bearer(roKey)...), libs, auth.Deploy, auth.ErrForbidden},
		{"read-only key read", req("GET", bearer(roKey)...), libs, auth.Read, nil},
		{"key as basic password", basic("anything", devKey), libs, auth.Deploy, nil},
		{"user password", basic("dev", pw), libs, auth.Deploy, nil},
		{"wrong password", basic("dev", "nope nope nope"), libs, auth.Read, auth.ErrUnauthenticated},
		{"unknown key", req("GET", bearer(iam.TokenPrefix+"nope")...), public, auth.Read, auth.ErrUnauthenticated},
		{"garbage bearer", req("GET", bearer("nope")...), public, auth.Read, auth.ErrUnauthenticated},
		{"admin key", req("DELETE", bearer(adminKey)...), private, auth.Delete, nil},
		{"scoped admin key in scope", req("DELETE", bearer(scopedAdmin)...), public, auth.Delete, nil},
		{"scoped admin key out of scope", req("GET", bearer(scopedAdmin)...), private, auth.Read, auth.ErrForbidden},
		{"bootstrap", req("DELETE", bearer("break-glass-token")...), private, auth.Delete, nil},
		{"bootstrap basic", basic("admin", "break-glass-token"), private, auth.Manage, nil},
		{"odd header", req("GET", "Authorization", "Negotiate abc"), public, auth.Read, auth.ErrUnauthenticated},
	}
	for _, c := range cases {
		err := f.svc.Authorize(c.r, c.rp, "", c.action)
		if (c.want == nil) != (err == nil) || (c.want != nil && !errors.Is(err, c.want)) {
			t.Errorf("%s: Authorize = %v, want %v", c.name, err, c.want)
		}
	}

	// Admin rights need an unscoped, writable key of an admin, or the bootstrap token.
	for name, c := range map[string]struct {
		r  *http.Request
		ok bool
	}{
		"admin key":    {req("POST", bearer(adminKey)...), true},
		"scoped admin": {req("POST", bearer(scopedAdmin)...), false},
		"dev key":      {req("POST", bearer(devKey)...), false},
		"bootstrap":    {req("POST", bearer("break-glass-token")...), true},
		"anonymous":    {req("POST"), false},
	} {
		if err := f.svc.Admin(c.r); (err == nil) != c.ok {
			t.Errorf("Admin(%s) = %v", name, err)
		}
	}

	// Disabling the owner stops their keys at once.
	yes := true
	if _, err := s.UpdateUser(ctx, "dev", iam.UserPatch{Disabled: &yes}); err != nil {
		t.Fatal(err)
	}
	if err := f.svc.Authorize(req("GET", bearer(devKey)...), libs, "", auth.Read); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("disabled owner's key: %v", err)
	}
	if err := f.svc.Authorize(basic("dev", pw), libs, "", auth.Read); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("disabled user's password: %v", err)
	}
}

func TestSessionsAndCSRF(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, _ := f.store.CreateUser(ctx, iam.NewUser{Username: "web", Password: pw, Admin: true})

	w := httptest.NewRecorder()
	// The client forged the first entry; the load balancer appended the real address.
	login := req("POST", "X-Forwarded-For", "203.0.113.66, 192.0.2.7")
	if err := f.svc.StartSession(w, login, u, "password"); err != nil {
		t.Fatal(err)
	}
	cookies := w.Result().Cookies()
	if len(cookies) != 1 || cookies[0].Name != auth.SessionCookie || !cookies[0].HttpOnly {
		t.Fatalf("cookies = %+v", cookies)
	}
	withCookie := func(method string, hdr ...string) *http.Request {
		r := req(method, hdr...)
		r.AddCookie(cookies[0])
		return r
	}
	p, err := f.svc.Principal(withCookie("GET"))
	if err != nil || p.Method != auth.MethodSession || p.Name() != "web" || !p.IsAdmin() {
		t.Fatalf("session principal %+v %v", p, err)
	}
	if err := f.svc.Admin(withCookie("POST")); !errors.Is(err, auth.ErrForbidden) {
		t.Errorf("cookie POST without CSRF header: %v", err)
	}
	if err := f.svc.Admin(withCookie("POST", auth.CSRFHeader, "1")); err != nil {
		t.Errorf("cookie POST with CSRF header: %v", err)
	}
	if ip := f.svc.ClientIP(login); ip != "192.0.2.7" {
		t.Errorf("client ip = %q", ip)
	}
	// A client can send its own X-Forwarded-For line: the balancer's entry is the last of the last line.
	for _, lines := range [][]string{
		{"203.0.113.66", "198.51.100.1, 192.0.2.7"},
		{"203.0.113.66, 203.0.113.67", "192.0.2.7"},
		{"", "192.0.2.7"},
	} {
		r := req("GET")
		for _, l := range lines {
			r.Header.Add("X-Forwarded-For", l)
		}
		if ip := f.svc.ClientIP(r); ip != "192.0.2.7" {
			t.Errorf("X-Forwarded-For lines %q: client ip = %q", lines, ip)
		}
	}
	junk := req("GET", "X-Forwarded-For", "192.0.2.7, junk")
	if ip := f.svc.ClientIP(junk); ip != "192.0.2.1" { // httptest's remote address: a forged left entry is never used
		t.Errorf("unparsable last entry: client ip = %q", ip)
	}

	// The middleware resolves once per request even with many checks.
	var calls int
	h := f.svc.Middleware(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		for range 3 {
			if p, err := f.svc.Principal(r); err == nil && p.User != nil {
				calls++
			}
		}
	}))
	h.ServeHTTP(httptest.NewRecorder(), withCookie("GET"))
	if calls != 3 {
		t.Errorf("principal calls = %d", calls)
	}

	rec := httptest.NewRecorder()
	f.svc.ClearSessionCookie(rec, req("POST"))
	if c := rec.Result().Cookies(); len(c) != 1 || c[0].MaxAge >= 0 {
		t.Errorf("clear cookie = %+v", c)
	}
	// An unknown session is an authentication error, not anonymous access.
	r := req("GET")
	r.AddCookie(&http.Cookie{Name: auth.SessionCookie, Value: "stale"})
	if _, err := f.svc.Principal(r); !errors.Is(err, auth.ErrUnauthenticated) {
		t.Errorf("stale session: %v", err)
	}
}

func TestAudit(t *testing.T) {
	f := setup(t)
	ctx := context.Background()
	u, _ := f.store.CreateUser(ctx, iam.NewUser{Username: "auditor"})
	key, tok, _ := f.store.CreateToken(ctx, u.ID, iam.NewToken{Name: "k"}, pol, "api")
	r := req("PUT", bearer(key)...)
	r.RemoteAddr = "192.0.2.9:1234"
	f.svc.Audit(r, "artifact.upload", "libs/a.jar", true, map[string]any{"size": 3})
	f.svc.Audit(req("GET"), "artifact.download", "libs/a.jar", false, nil)
	entries, err := f.log.List(ctx, audit.Filter{Action: "artifact"})
	if err != nil || len(entries) != 2 {
		t.Fatalf("entries = %+v %v", entries, err)
	}
	e := entries[1]
	if e.Actor != "auditor" || e.IP != "192.0.2.9" || e.Details["token"] != float64(tok.ID) {
		t.Errorf("entry = %+v", e)
	}
	if entries[0].Actor != "anonymous" || entries[0].Success {
		t.Errorf("anonymous entry = %+v", entries[0])
	}
}
