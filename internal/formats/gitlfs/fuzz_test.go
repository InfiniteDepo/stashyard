// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"bytes"
	"context"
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
	if req.Body != nil {
		_ = req.Body.Close()
	}
	b, _ := req.Context().Value(bodyKey{}).([]byte)
	return &http.Response{StatusCode: http.StatusOK, Header: http.Header{"Content-Type": {mediaType}},
		Body: io.NopCloser(bytes.NewReader(b)), ContentLength: int64(len(b)), Request: req}, nil
}

// FuzzUpstreamBatch reads an upstream's batch API answer as a remote does.
func FuzzUpstreamBatch(f *testing.F) {
	log := slog.New(slog.DiscardHandler)
	h := &handler{svc: &format.Services{Log: log,
		Fetcher: remote.NewFetcher(nil, nil, remote.Options{Attempts: 1, Transport: bodyTransport{}, Logger: log})}}
	rp := &repo.Repository{Name: "r", Kind: repo.Remote, Remote: &repo.RemoteConfig{URL: "https://huggingface.co/acme/model.git/info/lfs"}}
	a, b := strings.Repeat("a", 64), strings.Repeat("b", 64)
	objs := []object{{OID: a, Size: 5}, {OID: b, Size: 7}}
	batch := func(body []byte) (map[string]action, error) {
		out := map[string]action{}
		err := h.upstreamBatchChunk(context.WithValue(context.Background(), bodyKey{}, body), rp, objs, out)
		return out, err
	}
	answer := `{"transfer":"basic","hash_algo":"sha256","objects":[` +
		`{"oid":"` + a + `","size":5,"actions":{"download":{"href":"https://cdn-lfs.huggingface.co/x?sig=1","header":{"X-Sig":"y"},"expires_in":3600}}},` +
		`{"oid":"` + b + `","size":7,"error":{"code":404,"message":"Object does not exist"}},` +
		`{"oid":"` + strings.Repeat("c", 64) + `","size":1,"actions":{"download":{"href":"https://huggingface.co/c"}}}]}`
	if out, err := batch([]byte(answer)); err != nil || len(out) != 1 || out[a].size != 5 {
		f.Fatalf("the seed answer does not read: %+v, %v", out, err)
	}
	f.Add([]byte(answer))
	f.Add([]byte(`{"transfer":"ssh","objects":[]}`))
	f.Fuzz(func(t *testing.T, body []byte) {
		out, err := batch(body)
		if err != nil {
			return
		}
		for oid, act := range out {
			if oid != a && oid != b || act.size < 0 {
				t.Errorf("the batch answer gave %s %+v, which was not asked for", oid, act)
			}
			if u, err := url.Parse(act.href); err != nil || !hrefAllowed(rp, u) {
				t.Errorf("the batch answer's link %q was taken", act.href)
			}
		}
	})
}

func FuzzHrefAllowed(f *testing.F) {
	for _, s := range []string{"https://huggingface.co/x", "http://huggingface.co/x", "https://us.aws.cdn.hf.co/xet-bridge-us/x",
		"https://cdn-lfs.huggingface.co/x", "https://evilhf.co/x", "https://registry.example.org/x", "https://huggingface.co:8443/x"} {
		f.Add(s)
	}
	remotes := []*repo.Repository{
		{Remote: &repo.RemoteConfig{URL: "https://huggingface.co/acme/model.git/info/lfs"}},
		{Remote: &repo.RemoteConfig{URL: "https://lfs.example.org/info/lfs", FileHosts: []string{"objects.example.org"}}},
		{Remote: &repo.RemoteConfig{URL: "http://192.0.2.10:8080/info/lfs"}},
	}
	f.Fuzz(func(t *testing.T, href string) {
		u, err := url.Parse(href)
		if err != nil {
			return
		}
		for _, rp := range remotes {
			if hrefAllowed(rp, u) && u.Scheme != "https" && !strings.HasPrefix(rp.Remote.URL, "http://") {
				t.Errorf("hrefAllowed(%s, %q) over %q", rp.Remote.URL, href, u.Scheme)
			}
		}
	})
}

// FuzzLocks covers the lock API's inputs: lock IDs from paths, list limits, and transfer tokens' parts.
func FuzzLocks(f *testing.F) {
	for _, s := range []string{"a.bin", "dir/a.bin", lockID("a.bin"), "100", "-1", "payload.signature", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if id := lockID(s); !validLockID(id) {
			t.Errorf("lockID(%q) = %q, invalid", s, id)
		}
		if validLockID(s) {
			_ = lockPath(s)
		}
		if n, err := lockLimit(s); err == nil && (n < 1 || n > maxLockLimit) {
			t.Errorf("lockLimit(%q) = %d", s, n)
		}
		if p, sig, ok := cutDot(s); ok && p+"."+sig != s {
			t.Errorf("cutDot(%q) = %q, %q", s, p, sig)
		}
	})
}
