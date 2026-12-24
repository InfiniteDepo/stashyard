// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"archive/tar"
	"bytes"
	"context"
	"io"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage"
)

func TestNamesAndVersions(t *testing.T) {
	for s, want := range map[string]string{"apt": "apt", "MySQL": "mysql", "strongSwan-base": "strongswan-base", "a_b-1": "a_b-1",
		"9lives": "9lives", "_chef": "", "-x": "", "a.b": "", "": "", "a/b": "", "..": "", strings.Repeat("a", 101): ""} {
		if got, ok := parseName(s); ok != (want != "") || ok && got != want {
			t.Errorf("parseName(%q) = %q, %v", s, got, ok)
		}
	}
	for s, want := range map[string]string{"1.2.3": "1.2.3", "1.2": "1.2.0", "1_2_3": "1.2.3", "01.02.03": "1.2.3", "0.0.0": "0.0.0",
		"1": "", "1.2.3.4": "", "1.2.3-rc.1": "", "v1.2.3": "", "1.2.3\n": "", "latest": "", "1234567890.0.0": ""} {
		if got, ok := canonicalVersion(s); ok != (want != "") || got != want {
			t.Errorf("canonicalVersion(%q) = %q, %v", s, got, ok)
		}
	}
	for p, ok := range map[string]bool{"apt/apt-7.5.0.tgz": true, "my-cb/my-cb-1.0.0.tgz": true, "apt/apt-7.5.tgz": false,
		"apt/other-7.5.0.tgz": false, "Apt/Apt-1.0.0.tgz": false, "_chef/remote/universe.json": false, "apt/apt-1.0.0.tar.gz": false} {
		if _, _, got := parseArchivePath(p); got != ok {
			t.Errorf("parseArchivePath(%q) = %v", p, got)
		}
	}
	if n, v, _ := parseArchivePath("my-cb/my-cb-1.10.0.tgz"); n != "my-cb" || v != "1.10.0" {
		t.Errorf("parseArchivePath = %q %q", n, v)
	}
}

func TestReadCookbook(t *testing.T) {
	md := entry{name: "corp_tools/metadata.json", body: fuzzMetadataJSON}
	for name, tc := range map[string]struct {
		entries []entry
		err     string
	}{
		"knife share":           {entries: []entry{{name: "corp_tools/", typ: tar.TypeDir}, md, {name: "corp_tools/metadata.rb", body: "version '9.9.9'"}}},
		"metadata.rb only":      {entries: []entry{{name: "corp_tools/metadata.rb", body: fuzzMetadataRB}}},
		"a nested metadata":     {entries: []entry{{name: "corp_tools/spec/x/metadata.json", body: "{}"}, md}},
		"none":                  {entries: []entry{{name: "corp_tools/README.md"}}, err: "no <cookbook>/metadata.json"},
		"at the root only":      {entries: []entry{{name: "metadata.json", body: fuzzMetadataJSON}}, err: "no <cookbook>/metadata.json"},
		"two top directories":   {entries: []entry{md, {name: "other/metadata.rb", body: "version '1.0.0'"}}, err: "more than one top directory"},
		"twice":                 {entries: []entry{md, md}, err: "more than one corp_tools/metadata.json"},
		"a symlink":             {entries: []entry{md, {name: "corp_tools/files/passwd", body: "/etc/passwd", typ: tar.TypeSymlink}}, err: "link"},
		"a hard link":           {entries: []entry{md, {name: "corp_tools/files/x", body: "corp_tools/metadata.json", typ: tar.TypeLink}}, err: "link"},
		"a fifo":                {entries: []entry{md, {name: "corp_tools/fifo", typ: tar.TypeFifo}}, err: "neither a file"},
		"metadata up a level":   {entries: []entry{{name: "../corp_tools/metadata.json", body: `{"name":"evil","version":"1.0.0"}`}, md}, err: "outside its directory"},
		"metadata at /":         {entries: []entry{{name: "/corp_tools/metadata.json", body: `{"name":"evil","version":"1.0.0"}`}, md}, err: "outside its directory"},
		"a dotdot path only":    {entries: []entry{{name: "corp_tools/../x/metadata.json", body: fuzzMetadataJSON}}, err: "outside its directory"},
		"a file far up":         {entries: []entry{md, {name: "evil/../../../../tmp/x", body: "x"}}, err: "outside its directory"},
		"a file at /":           {entries: []entry{md, {name: "/etc/cron.d/x", body: "x"}}, err: "outside its directory"},
		"a directory up":        {entries: []entry{md, {name: "corp_tools/../../x/", typ: tar.TypeDir}}, err: "outside its directory"},
		"a backslash":           {entries: []entry{md, {name: `corp_tools\..\..\x`, body: "x"}}, err: "outside its directory"},
		"a bad name":            {entries: []entry{{name: "x/metadata.json", body: `{"name":"a b","version":"1.0.0"}`}}, err: "no valid cookbook name"},
		"a bad version":         {entries: []entry{{name: "x/metadata.json", body: `{"name":"x","version":"1.0.0-rc.1"}`}}, err: "no valid version"},
		"an underscore version": {entries: []entry{{name: "x/metadata.json", body: `{"name":"x","version":"1_0_0"}`}}, err: "no valid version"},
		"a dynamic version":     {entries: []entry{{name: "x/metadata.rb", body: "version IO.read('VERSION')"}}, err: "no version as a literal"},
		"metadata too large":    {entries: []entry{{name: "x/metadata.json", body: strings.Repeat(" ", maxMetadataFile+1)}}, err: "too large"},
	} {
		m, err := readCookbook(bytes.NewReader(fuzzCookbook(t, tc.entries...)))
		switch {
		case tc.err == "" && (err != nil || m.Name != "corp_tools" || m.Version != "1.2.0" || m.Dependencies["apt"] != ">= 7.0.0" ||
			m.Dependencies["yum"] == ""):
			t.Errorf("%s: %+v, %v", name, m, err)
		case tc.err != "" && (err == nil || !strings.Contains(err.Error(), tc.err)):
			t.Errorf("%s: err = %v, want %q", name, err, tc.err)
		}
	}
	// A cookbook whose metadata gives no name is named by its directory, as Chef names it.
	if m, err := readCookbook(bytes.NewReader(fuzzCookbook(t, entry{name: "Old_CB/metadata.rb", body: "version '0.1'"}))); err != nil ||
		m.Name != "old_cb" || m.Version != "0.1.0" {
		t.Errorf("an old cookbook = %+v, %v", m, err)
	}
	if _, err := readCookbook(strings.NewReader("not gzip")); err == nil {
		t.Error("read a cookbook that is not a .tgz")
	}
	defer func(n int64, e int) { maxUnpacked, maxEntries = n, e }(maxUnpacked, maxEntries)
	maxUnpacked = 4096
	big := fuzzCookbook(t, md, entry{name: "corp_tools/big", body: strings.Repeat("a", 8192)})
	if _, err := readCookbook(bytes.NewReader(big)); err == nil || !strings.Contains(err.Error(), "unpacked") {
		t.Errorf("a tarball over the unpacked cap: %v", err)
	}
	maxUnpacked, maxEntries = 1<<20, 3
	many := fuzzCookbook(t, md, entry{name: "corp_tools/a"}, entry{name: "corp_tools/b"}, entry{name: "corp_tools/c"})
	if _, err := readCookbook(bytes.NewReader(many)); err == nil || !strings.Contains(err.Error(), "entries") {
		t.Errorf("a tarball over the entry cap: %v", err)
	}
}

func TestParseMetadataRB(t *testing.T) {
	m, err := parseMetadataRB([]byte(fuzzMetadataRB + "description \"#{`id`}\"\nlicense 'MIT'\nname \"evil#{1}\"\n"))
	if err != nil || m.Name != "corp_tools" || m.Version != "1.2.0" || m.Maintainer != "Corp" || m.License != "MIT" ||
		m.Description != "" || m.Dependencies["yum"] != ">= 0.0.0" || m.Platforms["ubuntu"] != ">= 0.0.0" {
		t.Errorf("parseMetadataRB = %+v, %v", m, err)
	}
}

func TestParseUniverse(t *testing.T) {
	doc, err := parseUniverse([]byte(`{
		"apt": {"7.5.0": {"location_type": "opscode", "location_path": "https://supermarket.chef.io:443/api/v1",
			"download_url": "https://supermarket.chef.io:443/api/v1/cookbooks/apt/versions/7.5.0/download",
			"dependencies": {"Yum": ">= 1.0", "n": 1}},
			"0.1": {"location_type": "opscode"}, "0.1.0\n": {"location_type": "opscode"}, "1.0": {"location_type": "opscode"},
			"1.0.0": {"location_type": "opscode"}, "2.0.0": {"location_type": "uri"}},
		"MySQL": {"1.0.0": {"location_type": "supermarket"}},
		"Dup": {"1.0.0": {"location_type": "opscode"}}, "dup": {"2.0.0": {"location_type": "opscode"}},
		"bad name": {"1.0.0": {"location_type": "opscode"}}, "empty": {}}`))
	if err != nil {
		t.Fatal(err)
	}
	apt := doc.Cookbooks["apt"]
	if len(doc.Cookbooks) != 3 || len(apt) != 3 || apt["7.5.0"].Dependencies["yum"] != ">= 1.0" || len(apt["7.5.0"].Dependencies) != 1 ||
		apt["0.1.0"].Version != "0.1" || apt["1.0.0"].Version != "" || doc.Cookbooks["mysql"] == nil ||
		doc.Cookbooks["dup"]["2.0.0"].Version != "" || len(doc.Cookbooks["dup"]) != 1 {
		t.Errorf("parseUniverse = %+v", doc.Cookbooks)
	}
	// A lowercase spelling with no usable versions leaves the other spelling's versions alone.
	doc, err = parseUniverse([]byte(`{"Foo": {"1.0.0": {"location_type": "opscode"}}, "foo": {"2.0.0": {"location_type": "uri"}}}`))
	if err != nil || len(doc.Cookbooks["foo"]) != 1 {
		t.Errorf("parseUniverse = %+v, %v", doc, err)
	}
	if _, ok := doc.Cookbooks["foo"]["1.0.0"]; !ok {
		t.Errorf("parseUniverse lost Foo 1.0.0: %+v", doc.Cookbooks)
	}
	if _, err := parseUniverse([]byte(`[]`)); err == nil {
		t.Error("parseUniverse read an array")
	}
}

func TestUpstreamLinks(t *testing.T) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://supermarket.example.org/", FileHosts: []string{"cdn.example.org"}}}
	for link, want := range map[string]string{
		"/api/v1/cookbooks/apt/versions/1.0.0/download":            "https://supermarket.example.org/api/v1/cookbooks/apt/versions/1.0.0/download",
		"https://supermarket.example.org:443/api/v1/cookbooks/apt": "https://supermarket.example.org:443/api/v1/cookbooks/apt",
		"https://SUPERMARKET.example.org/x":                        "https://SUPERMARKET.example.org/x",
		"https://supermarket.example.org:8443/x":                   "",
		"//registry.example.org/x":                                 "",
		"http://supermarket.example.org/x":                         "",
		"https://user@supermarket.example.org/x":                   "",
		"https://cdn.example.org/x":                                "",
		"https:///x":                                               "",
	} {
		got, err := upstreamLink(rp, link)
		if (want == "") != (err != nil) || got != want {
			t.Errorf("upstreamLink(%q) = %q, %v", link, got, err)
		}
	}
	// A path-prefixed upstream (another Stashyard) has the paths appended, as clients do.
	prefixed := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://registry.example.org/chef/upstream"}}
	if got, _ := upstreamLink(prefixed, "/api/v1/cookbooks/x"); got != "https://registry.example.org/chef/upstream/api/v1/cookbooks/x" {
		t.Errorf("prefixed = %q", got)
	}
	if got, err := fileLink(rp, "https://cdn.example.org/x.tgz"); err != nil || got != "https://cdn.example.org/x.tgz" {
		t.Errorf("fileLink on a file host = %q, %v", got, err)
	}
	for _, l := range []string{"http://cdn.example.org/x", "https://192.0.2.1/x", "https://u:p@cdn.example.org/x"} {
		if _, err := fileLink(rp, l); err == nil {
			t.Errorf("fileLink(%q) accepted", l)
		}
	}
}

func TestSnippets(t *testing.T) {
	target := func(kind repo.Kind, anon bool) format.SnippetTarget {
		return format.SnippetTarget{URL: "https://registry.example.org/chef/chefs", Repo: &repo.Repository{Kind: kind, AnonymousRead: anon}}
	}
	all := func(ss []format.Snippet) string {
		var b strings.Builder
		for _, s := range ss {
			b.WriteString(s.Code + "\n")
		}
		return b.String()
	}
	local := all(Format{}.Snippets(target(repo.Local, false)))
	for _, want := range []string{`source({ artifactory: "https://registry.example.org/chef/chefs" }, api_key: ENV["STASHYARD_API_KEY"])`,
		"export STASHYARD_API_KEY=<your API key>\nberks install",
		"-m https://<user>:<your API key>@registry.example.org/chef/chefs", "-F tarball=@my_cookbook.tgz", "/api/v1/cookbooks"} {
		if !strings.Contains(local, want) {
			t.Errorf("local snippets lack %q:\n%s", want, local)
		}
	}
	remote := all(Format{}.Snippets(target(repo.Remote, true)))
	if strings.Contains(remote, "API key") || strings.Contains(remote, "api/v1/cookbooks") || !strings.Contains(remote, `source "https://`) {
		t.Errorf("anonymous remote snippets:\n%s", remote)
	}
}

// TestShareLimit shares, as knife does, a tarball as large as the repository allows: the limit applies to the
// tarball, not to the multipart encoding around it; one byte more is refused.
func TestShareLimit(t *testing.T) {
	h := &handler{svc: &format.Services{Blobs: blob.NewStore(nil, &memDriver{m: map[string][]byte{}})}}
	const limit = 1 << 20
	share := func(size int) (*blob.Upload, string, error) {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		fw, _ := mw.CreateFormFile("tarball", "x.tgz")
		_, _ = fw.Write(bytes.Repeat([]byte{0xa5}, size))
		_ = mw.WriteField("cookbook", `{"category":"Databases"}`)
		_ = mw.Close()
		r := httptest.NewRequest(http.MethodPost, "/chef/x/api/v1/cookbooks", &b)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		return h.ingestShare(r, limit)
	}
	upl, category, err := share(limit)
	if err != nil || upl.Size != limit || category != "Databases" {
		t.Fatalf("a %d-byte tarball: %v %q %v", limit, upl, category, err)
	}
	upl.Discard(context.Background())
	if _, _, err := share(limit + 1); err == nil {
		t.Error("a tarball over the limit was accepted")
	}
	for name, body := range map[string]func(*multipart.Writer){
		"no tarball": func(mw *multipart.Writer) { _ = mw.WriteField("cookbook", `{}`) },
		"two tarballs": func(mw *multipart.Writer) {
			for range 2 {
				fw, _ := mw.CreateFormFile("tarball", "x.tgz")
				_, _ = fw.Write([]byte("x"))
			}
		},
		"a bad category": func(mw *multipart.Writer) {
			fw, _ := mw.CreateFormFile("tarball", "x.tgz")
			_, _ = fw.Write([]byte("x"))
			_ = mw.WriteField("cookbook", `{"category":"a\nb"}`)
		},
	} {
		var b bytes.Buffer
		mw := multipart.NewWriter(&b)
		body(mw)
		_ = mw.Close()
		r := httptest.NewRequest(http.MethodPost, "/chef/x/api/v1/cookbooks", &b)
		r.Header.Set("Content-Type", mw.FormDataContentType())
		if _, _, err := h.ingestShare(r, limit); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// memDriver is a storage driver over memory, for a blob store that parsers read uploads from.
type memDriver struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (d *memDriver) Put(_ context.Context, key string, r io.Reader) (int64, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m[key] = b
	return int64(len(b)), nil
}

func (d *memDriver) Get(_ context.Context, key string, offset, length int64) (io.ReadCloser, error) {
	d.mu.Lock()
	b, ok := d.m[key]
	d.mu.Unlock()
	if !ok {
		return nil, storage.ErrNotFound
	}
	b = b[min(offset, int64(len(b))):]
	if length >= 0 {
		b = b[:min(length, int64(len(b)))]
	}
	return io.NopCloser(bytes.NewReader(b)), nil
}

func (d *memDriver) Stat(_ context.Context, key string) (storage.Info, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.m[key]
	if !ok {
		return storage.Info{}, storage.ErrNotFound
	}
	return storage.Info{Key: key, Size: int64(len(b))}, nil
}

func (d *memDriver) Move(_ context.Context, src, dst string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m[dst] = d.m[src]
	delete(d.m, src)
	return nil
}

func (d *memDriver) Delete(_ context.Context, key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, key)
	return nil
}

func (d *memDriver) List(context.Context, string, func(storage.Info) error) error { return nil }

func (d *memDriver) Ping(context.Context) error { return nil }
