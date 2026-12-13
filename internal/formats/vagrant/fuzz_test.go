// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strings"
	"testing"

	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

// bodyTransport answers every request with 200 and the body of the request's context.
type bodyTransport struct{}

type bodyKey struct{}

func (bodyTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	b, _ := req.Context().Value(bodyKey{}).([]byte)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {"application/json"}},
		Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: req}, nil
}

// FuzzFetchMetadata reads an upstream's box metadata (/api/v2/vagrant/<org>/<name>) as a remote does.
func FuzzFetchMetadata(f *testing.F) {
	log := slog.New(slog.DiscardHandler)
	h := &handler{svc: &format.Services{Log: log,
		Fetcher: remote.NewFetcher(nil, nil, remote.Options{Attempts: 1, Transport: bodyTransport{}, Logger: log})}}
	rp := &repo.Repository{Name: "r", Kind: repo.Remote,
		Remote: &repo.RemoteConfig{URL: "https://boxes.example.org", FileHosts: []string{"files.example.org"}}}
	b := box{"corp", "web"}
	fetch := func(body []byte) (*remoteMeta, error) {
		return h.fetchMetadata(context.WithValue(context.Background(), bodyKey{}, body), rp, remote.Upstream{Label: rp.Name}, b)
	}
	doc := `{"name":"Corp/Web","description":"","short_description":"a web box","versions":[` +
		`{"version":"1.0.0","status":"active","description_markdown":"first","providers":[` +
		`{"name":"virtualbox","url":"https://boxes.example.org/corp/web/1.0.0/virtualbox.box","checksum":"` + strings.Repeat("A", 64) +
		`","checksum_type":"SHA256","architecture":"amd64","default_architecture":true},` +
		`{"name":"libvirt","url":"https://files.example.org/x.box","checksum":"` + strings.Repeat("0", 32) + `","checksum_type":"md5"},` +
		`{"name":"vmware","url":"https://elsewhere.example.org/x.box","checksum":"` + strings.Repeat("0", 40) + `","checksum_type":"sha1"}]},` +
		`{"version":"0.9.0","status":"revoked","providers":[]},{"version":"../1","providers":[]}]}`
	if m, err := fetch([]byte(doc)); err != nil || len(m.Versions) != 1 || len(m.Versions[0].Providers) != 2 {
		f.Fatalf("the seed metadata does not read: %+v, %v", m, err)
	}
	f.Add([]byte(doc))
	f.Add([]byte(`{"name":"corp/web","versions":null}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		m, err := fetch(body)
		if err != nil {
			return
		}
		for _, v := range m.Versions {
			if !versionRE.MatchString(v.Version) || len(v.Providers) == 0 {
				t.Errorf("fetchMetadata listed %+v", v)
			}
			for _, p := range v.Providers {
				if !validChecksum(p.ChecksumType, p.Checksum) || !providerRE.MatchString(p.Name) || !archRE.MatchString(p.Architecture) {
					t.Errorf("fetchMetadata listed the provider %+v", p)
				}
			}
		}
	})
}

// FuzzProviderBody reads the body of a provider create or update, as createProvider and updateProvider do.
func FuzzProviderBody(f *testing.F) {
	for _, s := range []string{`{"provider":{"name":"virtualbox","architecture":"amd64","default_architecture":true,` +
		`"checksum":"ABC","checksum_type":"SHA256"}}`, `{"provider":{"name":"libvirt","url":"https://files.example.org/x.box"}}`,
		`{"provider":{"name":"x","url":"ftp://x"}}`, `{"provider":{"architecture":""}}`} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		var q providerBody
		if json.NewDecoder(bytes.NewReader(b)).Decode(&q) != nil {
			return
		}
		arch, err := archOf(&q, "unknown")
		if err != nil {
			return
		}
		p := &providerDoc{Name: q.Provider.Name, Architecture: arch, Hosted: true}
		if err := q.apply(p); err == nil && !p.Hosted && p.URL == "" {
			t.Errorf("apply(%s) made a provider elsewhere without a URL", b)
		}
	})
}

// FuzzBoxLocation accepts an upstream's box file links only on its host or remote.fileHosts.
func FuzzBoxLocation(f *testing.F) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://boxes.example.org", FileHosts: []string{"files.example.org"}}}
	for _, s := range []string{"https://boxes.example.org/a/b.box", "https://files.example.org/x.box", "http://boxes.example.org/a.box",
		"https://elsewhere.example.org/x.box", "/relative.box", "file:///etc/passwd"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, link string) {
		u, err := boxLocation(rp, link)
		if err != nil {
			return
		}
		// Parsed, not a prefix: https://boxes.example.org.elsewhere.example.org/ shares the prefix but not the host.
		if p, perr := url.Parse(u); perr != nil || p.Scheme != "https" ||
			(p.Host != "boxes.example.org" && p.Host != "files.example.org") {
			t.Errorf("boxLocation(%q) = %q, on neither the upstream's host nor a file host", link, u)
		}
	})
}
