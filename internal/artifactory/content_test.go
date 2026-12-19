// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"context"
	"errors"
	"io"
	"maps"
	"net/http"
	"net/http/httptest"
	"net/url"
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
		"/libs/a;k=1;k=2":               {key: "libs", path: "a", props: map[string]string{"k": "2"}},
		// What jf rt upload --build-name sends in GitHub Actions: vcs.revision and vcs.url twice, the last vcs.url
		// with .git.
		"/libs/build.bin;vcs.branch=main;vcs.org=InfiniteDepo;vcs.provider=github;vcs.repo=stashyard;vcs.revision=" +
			"0123abc;vcs.url=https%3A%2F%2Fgithub.com%2FInfiniteDepo%2Fstashyard;build.name=jf-build;build.number=42;" +
			"build.timestamp=1797648126049;vcs.revision=0123abc;vcs.url=https%3A%2F%2Fgithub.com%2FInfiniteDepo%2Fstashyard.git": {
			key: "libs", path: "build.bin", props: map[string]string{"vcs.branch": "main", "vcs.org": "InfiniteDepo",
				"vcs.provider": "github", "vcs.repo": "stashyard", "vcs.revision": "0123abc",
				"vcs.url": "https://github.com/InfiniteDepo/stashyard.git", "build.name": "jf-build", "build.number": "42",
				"build.timestamp": "1797648126049"}},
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
		c := h.newCapture(rec, context.Background(), false)
		c.out.Header().Set("Retry-After", "2")
		c.out.WriteHeader(http.StatusBadGateway)
		c.out.WriteHeader(http.StatusOK) // ignored
		_, _ = c.out.Write([]byte(body))
		if !c.finish() || rec.Code != http.StatusBadGateway || rec.Header().Get("Retry-After") != "2" ||
			strings.TrimSpace(rec.Body.String()) != `{"errors":[{"status":502,"message":"`+want+`"}]}` ||
			rec.Header().Get("X-Content-Type-Options") != "nosniff" || rec.Header().Get("Content-Security-Policy") != contentSecurityPolicy {
			t.Errorf("%q: %d %v %s", body, rec.Code, rec.Header(), rec.Body)
		}
	}
	// An error body that is read from a reader, and one too large, are kept within bounds.
	rec := httptest.NewRecorder()
	c := h.newCapture(&fastWriter{ResponseRecorder: rec}, context.Background(), false)
	c.out.WriteHeader(http.StatusNotFound)
	_, _ = c.out.(io.ReaderFrom).ReadFrom(strings.NewReader(`{"error":"gone"}`))
	_, _ = c.out.Write(make([]byte, maxErrorBody+1))
	if !c.finish() || !strings.Contains(rec.Body.String(), `"gone"`) {
		t.Errorf("error from a reader: %d %s", rec.Code, rec.Body)
	}
	rec = httptest.NewRecorder()
	c = h.newCapture(&fastWriter{ResponseRecorder: rec}, context.Background(), true)
	if _, err := c.out.Write([]byte(`{"path":"a"}`)); err != nil || c.finish() || rec.Body.Len() != 0 || c.status != 200 {
		t.Errorf("held success: %d %s", rec.Code, rec.Body)
	}
	if n, err := c.out.(io.ReaderFrom).ReadFrom(strings.NewReader("more")); err != nil || n != 4 || rec.Body.Len() != 0 {
		t.Errorf("held ReadFrom: %d %v %s", n, err, rec.Body)
	}
	c.out.(http.Flusher).Flush()
	if rec.Flushed {
		t.Error("a held answer was flushed")
	}
	// An error before anything was written.
	rec = httptest.NewRecorder()
	c = h.newCapture(rec, context.Background(), false)
	c.fail(errMultiValued)
	c.fail(errExplode) // ignored: already answered
	if !c.finish() || rec.Code != 400 || !strings.Contains(rec.Body.String(), "multi-valued") {
		t.Errorf("fail: %d %s", rec.Code, rec.Body)
	}
}

// fastWriter is a response writer with sendfile and flushing, as net/http's is.
type fastWriter struct {
	*httptest.ResponseRecorder
	readFrom int
}

func (f *fastWriter) ReadFrom(src io.Reader) (int64, error) {
	f.readFrom++
	return io.Copy(f.Body, src)
}

// A successful body goes straight to the real writer: its io.ReaderFrom and http.Flusher stay available, and the
// content type is made safe and the security headers set again before the status goes out.
func TestCaptureSuccessKeepsWriter(t *testing.T) {
	h := New(Options{})
	fw := &fastWriter{ResponseRecorder: httptest.NewRecorder()}
	c := h.newCapture(fw, context.Background(), false)
	rf, ok := c.out.(io.ReaderFrom)
	fl, ok2 := c.out.(http.Flusher)
	if !ok || !ok2 {
		t.Fatalf("the wrapped writer lost ReaderFrom (%v) or Flusher (%v)", ok, ok2)
	}
	c.out.Header().Set("Content-Type", "text/html")
	c.out.Header().Set("Content-Security-Policy", "sandbox")
	if n, err := rf.ReadFrom(strings.NewReader("<p>content</p>")); err != nil || n != 14 {
		t.Fatalf("ReadFrom = %d, %v", n, err)
	}
	fl.Flush()
	hdr := fw.Header()
	if fw.readFrom != 1 || fw.Body.String() != "<p>content</p>" || !fw.Flushed || fw.Code != 200 || c.finish() ||
		hdr.Get("Content-Type") != "application/octet-stream" || hdr.Get("Content-Disposition") != "attachment" ||
		hdr.Get("Content-Security-Policy") != contentSecurityPolicy {
		t.Errorf("success: readFrom %d, flushed %v, %d %v %q", fw.readFrom, fw.Flushed, fw.Code, hdr, fw.Body)
	}
	// A type that is safe stays.
	fw = &fastWriter{ResponseRecorder: httptest.NewRecorder()}
	c = h.newCapture(fw, context.Background(), false)
	c.out.Header().Set("Content-Type", "application/java-archive")
	c.out.WriteHeader(http.StatusOK)
	if fw.Header().Get("Content-Type") != "application/java-archive" || fw.Header().Get("Content-Disposition") != "" {
		t.Errorf("safe type: %v", fw.Header())
	}
}

// TestFileURL: each segment of the path is escaped on its own, empty ones (a//b, a trailing /) kept, as splitting
// on / and joining again does.
func TestFileURL(t *testing.T) {
	h := New(Options{PublicURL: "https://registry.example.org"})
	for _, path := range []string{"", "a", "a/b.txt", "a//b", "a/", "/a", "sp ace/50%/é/x#y?z", "a/../b"} {
		segs := strings.Split(path, "/")
		for i, s := range segs {
			segs[i] = url.PathEscape(s)
		}
		want := "https://registry.example.org" + Prefix + "/api/storage/" + url.PathEscape("my repo") + "/" + strings.Join(segs, "/")
		if got := h.fileURL("api/storage/", "my repo", path); got != want {
			t.Errorf("fileURL(%q) = %q, want %q", path, got, want)
		}
	}
}
