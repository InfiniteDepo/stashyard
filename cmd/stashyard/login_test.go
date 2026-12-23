// SPDX-License-Identifier: Apache-2.0

package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// fakeLogin serves the three requests stashyard login makes.
func fakeLogin(t *testing.T) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/v1/auth/login":
			http.SetCookie(w, &http.Cookie{Name: "stashyard_session", Value: "s", Path: "/"})
		case "/api/v1/tokens":
			if c, err := r.Cookie("stashyard_session"); err != nil || c.Value != "s" {
				w.WriteHeader(http.StatusUnauthorized)
				return
			}
			w.WriteHeader(http.StatusCreated)
			_ = json.NewEncoder(w).Encode(map[string]string{"secret": "sy_test"})
		case "/api/v1/auth/logout":
			w.WriteHeader(http.StatusNoContent)
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func runLogin(t *testing.T, creds string, args ...string) (string, error) {
	t.Helper()
	return loginWith(context.Background(), creds, args...)
}

func loginWith(ctx context.Context, creds string, args ...string) (string, error) {
	stdin = strings.NewReader("password\n")
	defer func() { stdin = os.Stdin }()
	var out, errb bytes.Buffer
	env := envMap(map[string]string{"STASHYARD_CREDENTIALS": creds, "USER": "dana"})
	err := login(ctx, args, &out, &errb, env)
	return errb.String(), err
}

func TestLoginRefusesRedirectToAnotherHost(t *testing.T) {
	var reached atomic.Int32
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		reached.Add(1)
		_, _ = io.Copy(io.Discard, r.Body)
		if len(r.Cookies()) > 0 || r.Header.Get("Authorization") != "" {
			t.Errorf("the other server got credentials: %v", r.Header)
		}
	}))
	defer other.Close()
	first := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, other.URL+r.URL.Path, http.StatusTemporaryRedirect)
	}))
	defer first.Close()
	// httptest servers both listen on 127.0.0.1; their hosts differ by port.
	creds := filepath.Join(t.TempDir(), "credentials.json")
	_, err := runLogin(t, creds, "-url", first.URL)
	if err == nil || !strings.Contains(err.Error(), "refusing to follow a redirect") {
		t.Errorf("login through a redirect to another host = %v", err)
	}
	if n := reached.Load(); n != 0 {
		t.Errorf("the other server got %d requests", n)
	}
	if _, err := os.Stat(creds); !os.IsNotExist(err) {
		t.Errorf("credentials saved: %v", err)
	}
}

func TestLoginSameServer(t *testing.T) {
	for _, c := range []struct {
		base, to string
		same     bool
	}{
		{"http://registry.example.org", "https://registry.example.org:443/x", true},
		{"http://registry.example.org", "https://registry.example.org/x", true},
		{"http://registry.example.org:80", "https://Registry.Example.org/x", true},
		{"https://registry.example.org", "https://registry.example.org:443/x", true},
		{"http://127.0.0.1:8080", "http://127.0.0.1:8080/x", true},
		{"http://registry.example.org", "https://registry.example.org:8443/x", false},
		{"http://registry.example.org", "http://registry.example.org:8080/x", false},
		{"http://127.0.0.1:8080", "https://127.0.0.1/x", false},
		{"https://registry.example.org", "http://registry.example.org/x", false},
		{"https://registry.example.org", "https://other.example.org/x", false},
	} {
		b, _ := url.Parse(c.base)
		u, _ := url.Parse(c.to)
		if got := sameServer(b, u); got != c.same {
			t.Errorf("sameServer(%s, %s) = %v, want %v", c.base, c.to, got, c.same)
		}
	}
}

func TestLoginCookiesStayWithTheServer(t *testing.T) {
	base, _ := url.Parse("https://registry.example.org")
	jar := &cookieJar{base: base}
	reg, _ := http.NewRequest(http.MethodGet, "https://registry.example.org/api/v1/auth/login", nil)
	elsewhere, _ := http.NewRequest(http.MethodGet, "https://other.example.org/", nil)
	jar.SetCookies(reg.URL, []*http.Cookie{{Name: "stashyard_session", Value: "s"}})
	jar.SetCookies(elsewhere.URL, []*http.Cookie{{Name: "planted", Value: "x"}})
	if cs := jar.Cookies(elsewhere.URL); len(cs) != 0 {
		t.Errorf("cookies for another host: %v", cs)
	}
	if cs := jar.Cookies(reg.URL); len(cs) != 1 || cs[0].Name != "stashyard_session" {
		t.Errorf("cookies for the server: %v", cs)
	}
}

func TestLoginPlainHTTPWarning(t *testing.T) {
	srv := fakeLogin(t)
	creds := filepath.Join(t.TempDir(), "credentials.json")
	errb, err := runLogin(t, creds, "-url", srv.URL) // http://127.0.0.1:port
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(errb, "warning") {
		t.Errorf("a loopback http URL warned: %q", errb)
	}
	for _, host := range []string{"localhost", "[::1]", "127.0.0.2"} {
		if !loopback(strings.Trim(host, "[]")) {
			t.Errorf("%s is not loopback", host)
		}
	}
	// A remote http URL warns before asking for the password (the request is then not sent: ctx is done).
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	errb, _ = loginWith(ctx, creds, "-url", "http://192.0.2.1:1")
	if !strings.Contains(errb, "warning: http://192.0.2.1:1 is not https") {
		t.Errorf("no warning for a remote http URL: %q", errb)
	}
}

func TestLoginCredentialsFileIsPrivate(t *testing.T) {
	srv := fakeLogin(t)
	creds := filepath.Join(t.TempDir(), "credentials.json")
	if err := os.WriteFile(creds, []byte("{}"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(creds, 0o644); err != nil { // #nosec G302 -- the permissions under test
		t.Fatal(err)
	}
	if _, err := runLogin(t, creds, "-url", srv.URL); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Stat(creds)
	if err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("credentials file: %v %v", err, fi.Mode())
	}
	b, _ := os.ReadFile(creds) // #nosec G304 -- test file
	if !strings.Contains(string(b), "sy_test") {
		t.Errorf("credentials = %s", b)
	}
	entries, _ := os.ReadDir(filepath.Dir(creds))
	if len(entries) != 1 {
		t.Errorf("left behind: %v", entries)
	}
}
