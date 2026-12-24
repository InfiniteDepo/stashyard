// SPDX-License-Identifier: Apache-2.0

package puppet

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func TestParseSlugAndModule(t *testing.T) {
	if m, v, _ := parseSlug("PuppetLabs-stdlib-9.6.0"); m != (mod{"puppetlabs", "stdlib"}) || v != "9.6.0" {
		t.Errorf("parseSlug(PuppetLabs-stdlib-9.6.0) = %v %q", m, v)
	}
	for s, want := range map[string]bool{
		"puppetlabs-stdlib-9.6.0": true, "corp-with_under-1.0.0-rc.1": true, "Corp42-tools-1.0.0+b.1": true,
		"corp-tools-1.0": false, "corp-Tools-1.0.0": false, "corp-_tools-1.0.0": false, "corp-tools": false,
		"co.rp-tools-1.0.0": false, "-tools-1.0.0": false, "corp-tools-01.0.0": false,
	} {
		if _, _, ok := parseSlug(s); ok != want {
			t.Errorf("parseSlug(%q) ok = %v", s, ok)
		}
	}
	for s, want := range map[string]mod{"puppetlabs-stdlib": {"puppetlabs", "stdlib"}, "puppetlabs/stdlib": {"puppetlabs", "stdlib"},
		"PuppetLabs-stdlib": {"puppetlabs", "stdlib"}} {
		if got, ok := parseModule(s); !ok || got != want {
			t.Errorf("parseModule(%q) = %v %v", s, got, ok)
		}
	}
	for _, s := range []string{"stdlib", "a/b/c", "a-b-c", "a/b-c", "a-B", "", "../x"} {
		if m, ok := parseModule(s); ok {
			t.Errorf("parseModule(%q) = %v", s, m)
		}
	}
}

func TestReadMetadata(t *testing.T) {
	md := fuzzMetadata
	for name, tc := range map[string]struct {
		files [][2]string
		err   string
	}{
		"pdk build":              {files: [][2]string{{"corp-tools-1.0.0/metadata.json", md}}},
		"a nested metadata.json": {files: [][2]string{{"corp-tools-1.0.0/spec/fixtures/metadata.json", "{}"}, {"corp-tools-1.0.0/metadata.json", md}}},
		"none":                   {files: [][2]string{{"corp-tools-1.0.0/README.md", ""}}, err: "no <module>/metadata.json"},
		"at the root only":       {files: [][2]string{{"metadata.json", md}}, err: "no <module>/metadata.json"},
		"two top directories": {files: [][2]string{{"a/metadata.json", md}, {"b/metadata.json", `{"name":"x-y"}`}},
			err: "more than one"},
	} {
		got, err := readMetadata(bytes.NewReader(fuzzModule(t, tc.files...)))
		switch {
		case tc.err == "" && (err != nil || string(got) != md):
			t.Errorf("%s: %q, %v", name, got, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err = %v, want %q", name, err, tc.err)
		}
	}
	if _, err := readMetadata(strings.NewReader("not gzip")); err == nil {
		t.Error("read a module that is not a .tar.gz")
	}
	defer func(n int64) { maxUnpacked = n }(maxUnpacked)
	maxUnpacked = 1024
	big := fuzzModule(t, [2]string{"x/metadata.json", md}, [2]string{"x/big", strings.Repeat("a", 4096)})
	if _, err := readMetadata(bytes.NewReader(big)); err == nil || !strings.Contains(err.Error(), "unpacked") {
		t.Errorf("a module over the unpacked cap: %v", err)
	}
}

func TestParseMetadata(t *testing.T) {
	m, v, out, err := parseMetadata([]byte("{\n  \"name\": \"corp/tools\",\n  \"version\": \"2.0.0-rc.1\"\n}"))
	if err != nil || m != (mod{"corp", "tools"}) || v != "2.0.0-rc.1" || string(out) != `{"name":"corp/tools","version":"2.0.0-rc.1"}` {
		t.Errorf("parseMetadata = %v %q %s %v", m, v, out, err)
	}
	for _, bad := range []string{`{"name":"tools","version":"1.0.0"}`, `{"name":"corp-tools","version":"1"}`,
		`{"name":"corp-tools","version":"1.0.0","dependencies":[{"name":"stdlib"}]}`, `[]`, `{"name":"corp-Tools","version":"1.0.0"}`} {
		if _, _, _, err := parseMetadata([]byte(bad)); err == nil {
			t.Errorf("parseMetadata(%s) accepted", bad)
		}
	}
}

func TestUpstreamLinks(t *testing.T) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://forge.example.org/", FileHosts: []string{"cdn.example.org"}}}
	for link, want := range map[string]string{
		"/v3/releases?module=a-b&offset=100":        "https://forge.example.org/v3/releases?module=a-b&offset=100",
		"https://forge.example.org/v3/releases?x=1": "https://forge.example.org/v3/releases?x=1",
		"//registry.example.org/x":                  "",
		"http://forge.example.org/x":                "",
		"https://user@forge.example.org/x":          "",
		"https://cdn.example.org/x":                 "",
	} {
		got, err := upstreamLink(rp, link)
		if (want == "") != (err != nil) || got != want {
			t.Errorf("upstreamLink(%q) = %q, %v", link, got, err)
		}
	}
	// A path-prefixed upstream (another Stashyard, say) has the paths appended, as puppet does.
	prefixed := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://registry.example.org/puppet/forge"}}
	if got, _ := upstreamLink(prefixed, "/v3/files/a-b-1.0.0.tar.gz"); got != "https://registry.example.org/puppet/forge/v3/files/a-b-1.0.0.tar.gz" {
		t.Errorf("prefixed = %q", got)
	}
	if got, err := fileLink(rp, "https://cdn.example.org/x"); err != nil || got != "https://cdn.example.org/x" {
		t.Errorf("fileLink on a file host = %q, %v", got, err)
	}
	for _, l := range []string{"http://cdn.example.org/x", "https://192.0.2.1/x"} {
		if _, err := fileLink(rp, l); err == nil {
			t.Errorf("fileLink(%q) accepted", l)
		}
	}
}

func TestUpstreamReleaseCheck(t *testing.T) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://forge.example.org"}}
	m := mod{"acme", "net"}
	ok := func() upstreamRelease {
		return upstreamRelease{Slug: "acme-net-1.0.0", Version: "1.0.0", Module: json.RawMessage(`{"deprecated_at":"2026-01-01 00:00:00 -0800"}`),
			Metadata: json.RawMessage(`{ "name": "acme-net", "version": "1.0.0" }`), FileURI: "/v3/files/acme-net-1.0.0.tar.gz",
			FileSize: 10, FileMD5: strings.Repeat("A", 32), FileSHA256: strings.Repeat("B", 64), CreatedAt: "2026-01-02 03:04:05 -0800"}
	}
	rel, err := ok().check(rp, m)
	if err != nil || rel.SHA256 != strings.Repeat("b", 64) || rel.MD5 != strings.Repeat("a", 32) ||
		rel.FileURL != "https://forge.example.org/v3/files/acme-net-1.0.0.tar.gz" || rel.Deprecated == "" ||
		string(rel.Metadata) != `{"name":"acme-net","version":"1.0.0"}` || rel.Created.Hour() != 11 {
		t.Errorf("check = %+v, %v", rel, err)
	}
	deleted := "2026-01-01"
	for name, change := range map[string]func(*upstreamRelease){
		"deleted":         func(u *upstreamRelease) { u.DeletedAt = &deleted },
		"another module":  func(u *upstreamRelease) { u.Metadata = json.RawMessage(`{"name":"other-net","version":"1.0.0"}`) },
		"another version": func(u *upstreamRelease) { u.Metadata = json.RawMessage(`{"name":"acme-net","version":"2.0.0"}`) },
		"another slug":    func(u *upstreamRelease) { u.Slug = "acme-net-2.0.0" },
		"no SHA-256":      func(u *upstreamRelease) { u.FileSHA256 = "" },
		"no file":         func(u *upstreamRelease) { u.FileURI = "" },
		"a file away":     func(u *upstreamRelease) { u.FileURI = "https://registry.example.org/x.tar.gz" },
		"a bad version":   func(u *upstreamRelease) { u.Version, u.Slug = "1.0", "acme-net-1.0" },
	} {
		u := ok()
		change(&u)
		if _, err := u.check(rp, m); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSnippets(t *testing.T) {
	target := func(kind repo.Kind, anon bool) format.SnippetTarget {
		return format.SnippetTarget{URL: "https://registry.example.org/puppet/forge", Repo: &repo.Repository{Kind: kind, AnonymousRead: anon}}
	}
	all := func(ss []format.Snippet) string {
		var b strings.Builder
		for _, s := range ss {
			b.WriteString(s.Code + "\n")
		}
		return b.String()
	}
	local := all(Format{}.Snippets(target(repo.Local, false)))
	for _, want := range []string{"module_repository https://registry.example.org/puppet/forge", "forge_authorization",
		"baseurl: 'https://registry.example.org/puppet/forge'", "authorization_token", "/v3/releases"} {
		if !strings.Contains(local, want) {
			t.Errorf("local snippets lack %q:\n%s", want, local)
		}
	}
	remote := all(Format{}.Snippets(target(repo.Remote, true)))
	if strings.Contains(remote, "authorization") || strings.Contains(remote, "/v3/releases") {
		t.Errorf("anonymous remote snippets:\n%s", remote)
	}
}

// TestJSONUploadLimit publishes, as the puppet_forge gem does, a module as large as the repository allows: the
// base64 the gem writes (a newline every 60 characters, which JSON escapes) fits the JSON body's limit.
func TestJSONUploadLimit(t *testing.T) {
	const limit = 1 << 20
	file := bytes.Repeat([]byte{0xa5}, limit)
	enc := base64.StdEncoding.EncodeToString(file)
	var lines strings.Builder
	for len(enc) > 60 {
		lines.WriteString(enc[:60] + "\n")
		enc = enc[60:]
	}
	lines.WriteString(enc + "\n")
	body, _ := json.Marshal(map[string]string{"file": lines.String()})
	r := httptest.NewRequest(http.MethodPost, "/puppet/x/v3/releases", bytes.NewReader(body))
	r.Header.Set("Content-Type", "application/json")
	got, done, err := uploadBody(r, limit)
	if err != nil {
		t.Fatalf("a %d-byte module in %d bytes of JSON: %v", limit, len(body), err)
	}
	defer done()
	if b, err := io.ReadAll(got); err != nil || !bytes.Equal(b, file) {
		t.Errorf("decoded %d bytes, %v", len(b), err)
	}
	r = httptest.NewRequest(http.MethodPost, "/puppet/x/v3/releases", bytes.NewReader(append(body[:len(body)-2], bytes.Repeat([]byte("QUFB"), limit/20)...)))
	r.Header.Set("Content-Type", "application/json")
	if _, _, err := uploadBody(r, limit); err == nil || !strings.Contains(err.Error(), "larger") {
		t.Errorf("a JSON body well over the limit: %v", err)
	}
}
