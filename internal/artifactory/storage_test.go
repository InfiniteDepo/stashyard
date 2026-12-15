// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

// TestParseStorage: what the request alone decides is decided before any lookup, the same whatever is stored.
func TestParseStorage(t *testing.T) {
	parse := func(method, target string) (*storageRequest, error) {
		r := httptest.NewRequest(method, "/x", nil)
		rest, query, _ := strings.Cut(target, "?")
		r.URL.RawQuery = query
		return parseStorage(r, rest)
	}
	s, err := parse("GET", "libs/a/b?list&deep=1&depth=3&listFolders=1&mdTimestamps=1&includeRootPath=1")
	if err != nil || s.key != "libs" || s.path != "a/b" || s.op != "list" || !s.deep || s.depth != 3 || !s.listFolders ||
		!s.mdTimestamps || !s.includeRoot {
		t.Errorf("list = %+v, %v", s, err)
	}
	s, err = parse("PUT", `libs/a?properties=k=v;k2=a\;b|k3=x%3Dy&recursive=0`)
	if err != nil || s.op != "properties" || fmt.Sprint(s.set) != "map[k:v k2:a;b k3:x=y]" || s.recursive {
		t.Errorf("PUT = %+v, %v", s, err)
	}
	s, err = parse("DELETE", "libs/a?properties=k1,k2,k1")
	if err != nil || fmt.Sprint(s.keys) != "[k1 k2]" || !s.recursive {
		t.Errorf("DELETE = %+v, %v", s, err)
	}
	s, err = parse("GET", "libs/a?properties")
	if err != nil || s.op != "properties" || s.keys != nil {
		t.Errorf("GET properties = %+v, %v", s, err)
	}
	s, err = parse("GET", "libs/")
	if err != nil || s.op != "" || s.path != "" {
		t.Errorf("root = %+v, %v", s, err)
	}
	for _, c := range []struct{ method, target, msg string }{
		{"GET", "libs/a?list&properties", "cannot be combined"},
		{"GET", "libs/a?stats", "?stats is not supported"},
		{"GET", "libs/a?list&depth=33", "depth must be 1 to 32"},
		{"GET", "libs/a?list&deep=x", "deep must be 0 or 1"},
		{"PUT", "libs/a", "take ?properties="},
		{"DELETE", "libs/a?list", "take ?properties="},
		{"PUT", "libs/a?properties=k=a,b", "multi-valued"},
		{"PUT", "libs/a?properties=k=a;k=b", "multi-valued"},
		{"PUT", "libs/a?properties=k", "is not key=value"},
		{"PUT", "libs/a?properties=;", "give key=value"},
		{"PUT", "libs/a?properties=k=v&recursive=yes", "recursive must be 0 or 1"},
		{"DELETE", "libs/a?properties=", "give the keys to delete"},
		{"GET", "libs/a;k=v", "matrix parameters"},
		{"GET", "libs/a%2Fb", "encoded '/'"},
		{"GET", "libs/a?x=%zz", "not validly percent-encoded"},
		{"PUT", "libs/a?properties=" + strings.Repeat("k", 200) + "=v", "invalid property"},
	} {
		_, err := parse(c.method, c.target)
		if err == nil || httpx.Status(err) != http.StatusBadRequest || !strings.Contains(err.Error(), c.msg) {
			t.Errorf("%s %s: %v, want 400 %q", c.method, c.target, err, c.msg)
		}
	}
	many := make([]string, 65)
	for i := range many {
		many[i] = fmt.Sprintf("k%d=v", i)
	}
	if _, err := parse("PUT", "libs/a?properties="+strings.Join(many, ";")); err == nil {
		t.Error("65 properties accepted")
	}
	if _, err := parse("GET", "libs/a?properties="+strings.Repeat("k", maxPropertyQuery)); err == nil {
		t.Error("a query string over 64 KiB accepted")
	}
	if s, err := parse("GET", "/a"); s != nil || !errors.Is(err, httpx.ErrNotFound) {
		t.Errorf("no key: %v %v", s, err)
	}
}

func TestSplitEscaped(t *testing.T) {
	for in, want := range map[string]string{
		`a;b|c`: "[a b c]", `a\;b`: `[a\;b]`, `a\\;b`: `[a\\ b]`, ``: "[]", `a;`: "[a ]", `\`: `[\]`,
	} {
		if got := fmt.Sprint(splitEscaped(in, ";|")); got != want {
			t.Errorf("splitEscaped(%q) = %s, want %s", in, got, want)
		}
	}
	if got := unescape(`a\,b\\c\`); got != `a,b\c\` {
		t.Errorf("unescape = %q", got)
	}
}

// TestDeepEntries: a deep listing lists files to depth, and with listFolders the folders on their way; a file
// deeper than maxListDepth refuses it unless depth is given; past ListingMax entries it is refused.
func TestDeepEntries(t *testing.T) {
	h := New(Options{ListingMax: 4})
	now := time.Date(2026, 1, 2, 3, 4, 5, 0, time.UTC)
	files := []artifact.FileEntry{{Path: "p/a/b/c.txt", UpdatedAt: now}, {Path: "p/a/d.txt", UpdatedAt: now.Add(time.Hour)},
		{Path: "p/e.txt", UpdatedAt: now}}
	uris := func(s *storageRequest) (string, error) {
		entries, _, err := h.deepEntries(s, "p/", files)
		var out []string
		for _, e := range entries {
			out = append(out, e.URI)
		}
		return strings.Join(out, " "), err
	}
	for _, c := range []struct {
		s    storageRequest
		want string
	}{
		{storageRequest{}, "/a/b/c.txt /a/d.txt /e.txt"},
		{storageRequest{depth: 1}, "/e.txt"},
		{storageRequest{depth: 2}, "/a/d.txt /e.txt"},
		{storageRequest{depth: 1, listFolders: true}, "/a /e.txt"},
		{storageRequest{depth: 2, listFolders: true}, "/a /a/b /a/d.txt /e.txt"},
	} {
		if got, err := uris(&c.s); err != nil || got != c.want {
			t.Errorf("%+v = %s %v, want %s", c.s, got, err, c.want)
		}
	}
	entries, _, _ := h.deepEntries(&storageRequest{depth: 1, listFolders: true}, "p/", files)
	if entries[0].LastModified != stamp(now.Add(time.Hour)) || entries[0].Size != "-1" {
		t.Errorf("folder a = %+v: want its newest file's time", entries[0])
	}
	if _, err := uris(&storageRequest{listFolders: true}); err == nil || !strings.Contains(err.Error(), "maxEntries") {
		t.Errorf("5 entries with ListingMax 4: %v", err)
	}
	deep := []artifact.FileEntry{{Path: "p/" + strings.Repeat("d/", maxListDepth) + "f"}}
	if _, _, err := h.deepEntries(&storageRequest{}, "p/", deep); err == nil {
		t.Error("a file 33 levels down listed without depth")
	}
	if _, _, err := h.deepEntries(&storageRequest{depth: maxListDepth}, "p/", deep); err != nil {
		t.Errorf("with depth: %v", err)
	}
}

// TestStorageAnonymousList: a listing asks an anonymous caller for credentials before anything is looked up.
func TestStorageAnonymousList(t *testing.T) {
	if !errors.Is(errListAnonymous, auth.ErrUnauthenticated) || httpx.Status(errListAnonymous) != http.StatusUnauthorized {
		t.Errorf("errListAnonymous = %v", errListAnonymous)
	}
}
