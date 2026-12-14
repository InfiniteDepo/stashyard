// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"errors"
	"maps"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
)

func TestParseFile(t *testing.T) {
	for in, want := range map[string]fileRequest{
		"/libs/a/b.txt":                 {key: "libs", path: "a/b.txt"},
		"/libs/a/":                      {key: "libs", path: "a", folder: true},
		"/libs":                         {key: "libs"},
		"/libs/":                        {key: "libs"},
		"/Libs%2Dlocal/a%20b/c%3Bd.txt": {key: "Libs-local", path: "a b/c;d.txt"},
		"/libs/a.txt;k=v;e=;x=a+b%2Cc;": {key: "libs", path: "a.txt", props: map[string]string{"k": "v", "e": "", "x": "a b,c"}},
		"/libs/a.txt;":                  {key: "libs", path: "a.txt", props: map[string]string{}},
		"/libs/a.txt;flag":              {key: "libs", path: "a.txt", props: map[string]string{"flag": ""}},
	} {
		got, err := parseFile(in)
		if err != nil || got == nil || got.key != want.key || got.path != want.path || got.folder != want.folder ||
			(got.props == nil) != (want.props == nil) || !maps.Equal(got.props, want.props) {
			t.Errorf("parseFile(%q) = %+v, %v; want %+v", in, got, err, want)
		}
	}
	for _, in := range []string{"", "/", ";k=v"} {
		if got, err := parseFile(in); got != nil || err != nil {
			t.Errorf("parseFile(%q) = %+v, %v; want nothing", in, got, err)
		}
	}
	for in, want := range map[string]error{
		"/libs/a%2Fb":         errEncodedSlash,
		"/libs%2fx/b":         errEncodedSlash,
		"/libs/%zz":           errBadEscape,
		"/%zz/a":              errBadEscape,
		"/libs/a;k=v/b":       errParamsNotLast,
		"/libs/a;k=1,2":       errMultiValued,
		"/libs/a;k=1;k=2":     errMultiValued,
		"/libs/a;k=%zz":       errBadEscape,
		"/libs/a;%zz=1":       errBadEscape,
		"/libs/a;bad%20key=1": artifact.ErrInvalidProperty,
		"/libs/a//b":          artifact.ErrInvalidPath,
		"/libs/a/../b":        artifact.ErrInvalidPath,
	} {
		if _, err := parseFile(in); !errors.Is(err, want) {
			t.Errorf("parseFile(%q) = %v, want %v", in, err, want)
		}
	}
	// Every refusal is a 400.
	for _, err := range []error{errEncodedSlash, errBadEscape, errParamsNotLast, errMultiValued, errParamsMethod,
		errExplode, errFolderPut, errRootDelete} {
		if httpx.Status(err) != http.StatusBadRequest {
			t.Errorf("%v: %d", err, httpx.Status(err))
		}
	}
	if httpx.Status(errChecksumSHA256) != 404 || httpx.Status(errChecksumUnknown) != 404 || httpx.Status(errCacheWrite) != 405 {
		t.Error("checksum deploy and cache statuses")
	}
}

func TestChecksumHeaders(t *testing.T) {
	const (
		s256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
		s1   = "0123456789abcdef0123456789abcdef01234567"
		m5   = "0123456789abcdef0123456789abcdef"
	)
	hdr := func(kv ...string) http.Header {
		h := http.Header{}
		for i := 0; i < len(kv); i += 2 {
			h.Set(kv[i], kv[i+1])
		}
		return h
	}
	for name, c := range map[string]struct {
		h    http.Header
		want checksums
	}{
		"none":              {hdr(), checksums{}},
		"specific":          {hdr(headerSHA1, strings.ToUpper(s1), headerMD5, m5, headerSHA256, s256), checksums{s1, m5, s256}},
		"X-Checksum sha256": {hdr(headerChecksum, s256), checksums{SHA256: s256}},
		"X-Checksum sha1":   {hdr(headerChecksum, s1), checksums{SHA1: s1}},
		"X-Checksum md5":    {hdr(headerChecksum, " "+m5+" "), checksums{MD5: m5}},
		"both, agreeing":    {hdr(headerChecksum, s256, headerSHA256, strings.ToUpper(s256)), checksums{SHA256: s256}},
	} {
		got, err := checksumHeaders(c.h)
		if err != nil || got != c.want {
			t.Errorf("%s: %+v, %v", name, got, err)
		}
	}
	for name, h := range map[string]http.Header{
		"short sha1":      hdr(headerSHA1, s1[:39]),
		"not hex":         hdr(headerMD5, strings.Repeat("g", 32)),
		"sha256 too long": hdr(headerSHA256, s256+"0"),
		"X-Checksum odd":  hdr(headerChecksum, "abc"),
		"disagreeing":     hdr(headerChecksum, s1, headerSHA1, strings.Repeat("0", 40)),
	} {
		if _, err := checksumHeaders(h); httpx.Status(err) != http.StatusBadRequest {
			t.Errorf("%s: %v", name, err)
		}
	}
}

// A handler's error answer is rewritten in Artifactory's shape, whatever its body; a held success is not passed on.
func TestCapture(t *testing.T) {
	h := New(Options{})
	for body, want := range map[string]string{
		`{"error":"not found: x"}`: "not found: x",
		"plain text":               "Bad Gateway",
		"":                         "Bad Gateway",
	} {
		rec := httptest.NewRecorder()
		c := &capture{ResponseWriter: rec, h: h}
		c.Header().Set("Retry-After", "2")
		c.WriteHeader(http.StatusBadGateway)
		c.WriteHeader(http.StatusOK) // ignored
		_, _ = c.Write([]byte(body))
		if !c.finish() || rec.Code != http.StatusBadGateway || rec.Header().Get("Retry-After") != "2" ||
			strings.TrimSpace(rec.Body.String()) != `{"errors":[{"status":502,"message":"`+want+`"}]}` {
			t.Errorf("%q: %d %v %s", body, rec.Code, rec.Header(), rec.Body)
		}
	}
	rec := httptest.NewRecorder()
	c := &capture{ResponseWriter: rec, h: h, hold: true}
	if _, err := c.Write([]byte(`{"path":"a"}`)); err != nil || c.finish() || rec.Body.Len() != 0 || c.status != 200 {
		t.Errorf("held success: %d %s", rec.Code, rec.Body)
	}
	// An error before anything was written.
	rec = httptest.NewRecorder()
	c = &capture{ResponseWriter: rec, h: h}
	c.fail(errMultiValued)
	c.fail(errExplode) // ignored: already answered
	if !c.finish() || rec.Code != 400 || !strings.Contains(rec.Body.String(), "multi-valued") {
		t.Errorf("fail: %d %s", rec.Code, rec.Body)
	}
}
