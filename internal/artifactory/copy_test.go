// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"slices"
	"testing"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

func TestParseCopyQuery(t *testing.T) {
	for _, c := range []struct {
		query, key, path string
		folder, dry, ff  bool
	}{
		{"to=/libs/a/b.jar", "libs", "a/b.jar", false, false, false},
		{"to=libs/a/", "libs", "a", true, false, false},
		{"to=/libs", "libs", "", false, false, false},
		// A root is a root, with or without its '/'.
		{"to=/libs/&dry=1&failFast=true&suppressLayouts=0", "libs", "", false, true, true},
		// The value is decoded: a ';' or '%' is part of the name.
		{"to=%2Flibs%2Fa%3Bb%25c.txt", "libs", "a;b%c.txt", false, false, false},
	} {
		q, _ := url.ParseQuery(c.query)
		o, err := parseCopyQuery(q)
		if err != nil || o.to.key != c.key || o.to.path != c.path || o.to.folder != c.folder || o.to.props != nil ||
			o.dry != c.dry || o.failFast != c.ff {
			t.Errorf("%q = %+v %+v, %v", c.query, o, o.to, err)
		}
	}
	for _, query := range []string{
		"", "to=", "to=/", "dry=1", "to=/libs/a&dry=2", "to=/libs/a&failFast=yes", "to=/libs/a&suppressLayouts=x",
		"to=/libs/a&to=/libs/b", "to=/libs/a&atomic=1", "to=/libs/../a", "to=/libs/a//b", "to=/libs/a%5Cb",
		// No repository: a leading '/' too many.
		"to=//x", "to=//", "to=///", "to=//libs/a",
	} {
		q, _ := url.ParseQuery(query)
		if _, err := parseCopyQuery(q); httpx.Status(err) != 400 {
			t.Errorf("%q = %v, want 400", query, err)
		}
	}
}

func TestCopyPairs(t *testing.T) {
	for _, c := range []struct {
		name   string
		src    fileRequest
		files  []string
		folder bool
		to     fileRequest
		want   []copyPair
	}{
		{"file to a path", fileRequest{path: "a/b.txt"}, []string{"a/b.txt"}, false, fileRequest{path: "c/d.txt"},
			[]copyPair{{"a/b.txt", "c/d.txt"}}},
		{"file into a folder", fileRequest{path: "a/b.txt"}, []string{"a/b.txt"}, false,
			fileRequest{path: "c", folder: true}, []copyPair{{"a/b.txt", "c/b.txt"}}},
		{"file to a root", fileRequest{path: "a/b.txt"}, []string{"a/b.txt"}, false, fileRequest{},
			[]copyPair{{"a/b.txt", "b.txt"}}},
		{"folder to a path", fileRequest{path: "a"}, []string{"a/x", "a/y/z"}, true, fileRequest{path: "c"},
			[]copyPair{{"a/x", "c/x"}, {"a/y/z", "c/y/z"}}},
		{"folder into a folder", fileRequest{path: "a", folder: true}, []string{"a/x"}, true,
			fileRequest{path: "c", folder: true}, []copyPair{{"a/x", "c/a/x"}}},
		{"folder to a root", fileRequest{path: "p/a"}, []string{"p/a/x"}, true, fileRequest{},
			[]copyPair{{"p/a/x", "a/x"}}},
		{"root to a path", fileRequest{}, []string{"x", "y/z"}, true, fileRequest{path: "c"},
			[]copyPair{{"x", "c/x"}, {"y/z", "c/y/z"}}},
		{"root into a folder", fileRequest{}, []string{"x"}, true, fileRequest{path: "c", folder: true},
			[]copyPair{{"x", "c/x"}}},
	} {
		got, err := copyPairs(&c.src, c.files, c.folder, &c.to)
		if err != nil || !slices.Equal(got, c.want) {
			t.Errorf("%s = %v, %v; want %v", c.name, got, err, c.want)
		}
	}
	// A file to a repository's root under no name has no path.
	if _, err := copyPairs(&fileRequest{}, []string{""}, false, &fileRequest{}); err == nil {
		t.Error("an empty target path")
	}
}

func TestSearchLimited(t *testing.T) {
	for p, want := range map[string]bool{
		"/api/search/aql": true, "/api/build": true, "/api/security/token": true, "/api/copy/libs/a": true,
		"/api/move/libs/a": true, "/api/storage/libs": false, "/api/security/encryptedPassword": false,
		"/libs/api/copy/x": false,
	} {
		if searchLimited(p) != want {
			t.Errorf("%s = %v", p, !want)
		}
	}
}

// TestCopyNoSourceKey: a source path naming no repository answers 400 before anything else is looked at.
func TestCopyNoSourceKey(t *testing.T) {
	h := New(Options{})
	for _, rest := range []string{"/x", "/", "//a"} {
		for _, move := range []bool{false, true} {
			rec := httptest.NewRecorder()
			h.copyOrMove(rec, httptest.NewRequest(http.MethodPost, "/artifactory/api/copy/?to=/libs/a", nil), rest, move)
			if rec.Code != http.StatusBadRequest {
				t.Errorf("%q (move %v) = %d %s", rest, move, rec.Code, rec.Body)
			}
		}
	}
}
