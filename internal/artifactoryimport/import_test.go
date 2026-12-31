// SPDX-License-Identifier: Apache-2.0

package artifactoryimport

import (
	"bytes"
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestSourceErrors(t *testing.T) {
	ctx := context.Background()
	for _, c := range []struct {
		name     string
		override func(w http.ResponseWriter, r *http.Request) bool
		token    string
		want     error
		msg      string
	}{
		{name: "bad token", token: "wrong-token", want: ErrUnauthorized, msg: "HTTP 401: Bad credentials"},
		{name: "forbidden", want: ErrUnauthorized, msg: "HTTP 403", override: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusForbidden)
			// An error message that quotes the token is printed without it.
			_, _ = w.Write([]byte(`{"errors":[{"status":403,"message":"token ` + testToken + ` is not an admin"}]}`))
			return true
		}},
		{name: "wrong base URL", want: ErrNotFound, msg: "is the URL Artifactory's base URL", override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories" {
				http.NotFound(w, r)
				return true
			}
			return false
		}},
		{name: "malformed list", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/users" {
				_, _ = w.Write([]byte(`[{"name": "dana"`))
				return true
			}
			return false
		}},
		{name: "malformed object", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories/npm" {
				_, _ = w.Write([]byte(`"just a string"`))
				return true
			}
			return false
		}},
		{name: "trailing data", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/groups" {
				_, _ = w.Write([]byte(`[] []`))
				return true
			}
			return false
		}},
		{name: "entry without a name", want: ErrMalformed, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/security/groups" {
				_, _ = w.Write([]byte(`[{"uri": "x"}]`))
				return true
			}
			return false
		}},
		{name: "too large", want: ErrTooLarge, override: func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories/npm" {
				_, _ = w.Write([]byte(`{"key":"npm","description":"`))
				_, _ = w.Write(bytes.Repeat([]byte("x"), MaxObjectBytes))
				_, _ = w.Write([]byte(`"}`))
				return true
			}
			return false
		}},
		{name: "server error", msg: "HTTP 500", override: func(w http.ResponseWriter, r *http.Request) bool {
			w.WriteHeader(http.StatusInternalServerError)
			return true
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			art := newFakeArtifactory(t)
			art.override = c.override
			tok := testToken
			if c.token != "" {
				tok = c.token
			}
			s, err := NewSource(art.base(), tok, art.Client())
			if err != nil {
				t.Fatal(err)
			}
			_, err = s.Read(ctx)
			if err == nil || (c.want != nil && !errors.Is(err, c.want)) || !strings.Contains(err.Error(), c.msg) {
				t.Fatalf("Read = %v, want %v with %q", err, c.want, c.msg)
			}
			noSecrets(t, "the error", err.Error())
		})
	}
}

func TestObjectGoneBetweenListAndReadIsReported(t *testing.T) {
	art, st := newFakeArtifactory(t), newFakeStashyard()
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/artifactory/api/security/users/dana" {
			w.WriteHeader(http.StatusNotFound)
			return true
		}
		return false
	}
	_, out := run(t, art, st, true, testOptions)
	wantLines(t, out, "  user dana: listed by Artifactory but not found when read")
}

func TestPagedLists(t *testing.T) {
	ctx := context.Background()
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/artifactory/api/security/users" {
			return false
		}
		switch r.URL.Query().Get("cursor") {
		case "":
			_, _ = w.Write([]byte(`{"users":[{"name":"dana"}],"cursor":"page-2"}`))
		case "page-2":
			_, _ = w.Write([]byte(`{"users":[{"name":"ellis"},{"name":"dana"}],"cursor":""}`))
		}
		return true
	}
	snap, err := art.source(t).Read(ctx)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, u := range snap.Users {
		names = append(names, u["name"].(string))
	}
	if !reflect.DeepEqual(names, []string{"dana", "ellis"}) {
		t.Errorf("users %v", names)
	}

	// A cursor that comes back again is an error, not an endless loop.
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path != "/artifactory/api/security/users" {
			return false
		}
		_, _ = w.Write([]byte(`{"users":[{"name":"dana"}],"cursor":"same"}`))
		return true
	}
	if _, err := art.source(t).Read(ctx); !errors.Is(err, ErrMalformed) || !strings.Contains(err.Error(), "cursor repeats") {
		t.Errorf("repeating cursor: %v", err)
	}
}

func TestTokenNotForwardedOnRedirectToAnotherHost(t *testing.T) {
	ctx := context.Background()
	var leaked []string
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("Authorization")+r.Header.Get("X-JFrog-Art-Api"))
		_, _ = w.Write([]byte(`[]`))
	}))
	defer other.Close()
	for _, tok := range []string{testToken, "AKCp-test-api-key-not-real"} {
		art := newFakeArtifactory(t)
		art.override = func(w http.ResponseWriter, r *http.Request) bool {
			if r.URL.Path == "/artifactory/api/repositories" {
				http.Redirect(w, r, other.URL+"/artifactory/api/repositories", http.StatusFound)
				return true
			}
			return false
		}
		s, err := NewSource(art.base(), tok, nil)
		if err != nil {
			t.Fatal(err)
		}
		_, err = s.Read(ctx)
		if err == nil || !strings.Contains(err.Error(), "refusing to follow a redirect") {
			t.Errorf("Read = %v", err)
		}
		if strings.Contains(err.Error(), tok) {
			t.Errorf("the error holds the token: %v", err)
		}
	}
	if len(leaked) != 0 {
		t.Errorf("the other host was asked: %q", leaked)
	}

	// A redirect on the same server is followed, with the token.
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		switch r.URL.Path {
		case "/artifactory/api/repositories":
			http.Redirect(w, r, "/artifactory/api/moved-repositories", http.StatusMovedPermanently)
			return true
		case "/artifactory/api/moved-repositories":
			if r.Header.Get("Authorization") != "Bearer "+testToken {
				w.WriteHeader(http.StatusUnauthorized)
				return true
			}
			_, _ = w.Write([]byte(`[{"key": "npm"}]`))
			return true
		}
		return false
	}
	snap, err := art.source(t).Read(ctx)
	if err != nil || len(snap.Repositories) != 1 {
		t.Errorf("Read through a same-host redirect = %v, %v", snap, err)
	}
}

func TestAPIKeyHeader(t *testing.T) {
	art := newFakeArtifactory(t)
	var got http.Header
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		got = r.Header.Clone()
		_, _ = w.Write([]byte(`[]`))
		return true
	}
	s, err := NewSource(art.base(), "AKCp-test-api-key-not-real", nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := s.Read(context.Background()); err != nil {
		t.Fatal(err)
	}
	if got.Get("X-JFrog-Art-Api") != "AKCp-test-api-key-not-real" || got.Get("Authorization") != "" {
		t.Errorf("headers %v", got)
	}
}

func TestNewSourceRefusesCredentialsInTheURL(t *testing.T) {
	for _, u := range []string{"artifactory.example.com", "ftp://artifactory.example.com", "https://u:p@artifactory.example.com/artifactory",
		"https://artifactory.example.com/artifactory?token=x"} {
		if _, err := NewSource(u, testToken, nil); err == nil {
			t.Errorf("NewSource(%q) accepted", u)
		}
	}
	if _, err := NewSource("https://artifactory.example.com/artifactory/", "", nil); err == nil {
		t.Error("an empty token accepted")
	}
}

func TestReadToken(t *testing.T) {
	dir := t.TempDir()
	file := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	if tok, err := ReadToken(file("ok", "  "+testToken+"\n")); err != nil || tok != testToken {
		t.Errorf("ReadToken = %q, %v", tok, err)
	}
	for name, body := range map[string]string{"empty": "\n", "two": "a\nb\n", "space": "a b",
		"large": strings.Repeat("x", MaxTokenBytes+1)} {
		if _, err := ReadToken(file(name, body)); err == nil {
			t.Errorf("ReadToken(%s) accepted", name)
		} else if strings.Contains(err.Error(), body) && body != "\n" {
			t.Errorf("ReadToken(%s) error quotes the file: %v", name, err)
		}
	}
	if _, err := ReadToken(filepath.Join(dir, "missing")); err == nil {
		t.Error("a missing file accepted")
	}
}

func TestDotNamesAreRefused(t *testing.T) {
	art := newFakeArtifactory(t)
	art.override = func(w http.ResponseWriter, r *http.Request) bool {
		if r.URL.Path == "/artifactory/api/repositories" {
			_, _ = w.Write([]byte(`[{"key": ".."}]`))
			return true
		}
		return false
	}
	if _, err := art.source(t).Read(context.Background()); !errors.Is(err, ErrMalformed) {
		t.Errorf("Read = %v", err)
	}
}

func TestWholeRunIsBounded(t *testing.T) {
	art := newFakeArtifactory(t)
	s := art.source(t)
	s.maxTotal = 4 << 10 // the testdata is larger than this in all, though each response is smaller
	if _, err := s.Read(context.Background()); !errors.Is(err, ErrTooLarge) || !strings.Contains(err.Error(), "in all") {
		t.Errorf("Read = %v", err)
	}
}
