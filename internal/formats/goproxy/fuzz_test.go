// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"io"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func fuzzModZip(f *testing.F, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, body := range files {
		w, err := zw.Create(name)
		if err != nil {
			f.Fatal(err)
		}
		_, _ = w.Write([]byte(body))
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

// FuzzCheckZip checks an uploaded module zip as an upload does.
func FuzzCheckZip(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	h := &handler{}
	m := mod{path: "example.org/hello", esc: "example.org/hello"}
	check := func(b []byte) ([]byte, error) {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return nil, err
		}
		defer u.Discard(ctx)
		return h.checkZip(ctx, u, m, "v1.0.0")
	}
	for _, files := range []map[string]string{
		{"example.org/hello@v1.0.0/go.mod": "module example.org/hello\n\ngo 1.22\n", "example.org/hello@v1.0.0/hello.go": "package hello\n"},
		{"example.org/hello@v1.0.0/hello.go": "package hello\n"}, // no go.mod: a minimal one
	} {
		b := fuzzModZip(f, files)
		if gomod, err := check(b); err != nil || !bytes.HasPrefix(gomod, []byte("module example.org/hello")) {
			f.Fatalf("the seed module zip does not check: %q, %v", gomod, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = check(b) })
}

// FuzzRequestPath reads a request path as ServeHTTP does (parseRequest), and names the module's files from it.
func FuzzRequestPath(f *testing.F) {
	for _, s := range []string{"github.com/!azure/sdk/@v/v1.0.0.zip", "example.org/hello/@v/list", "example.org/hello/@latest",
		"example.org/hello/@v/v0.0.0-20260101000000-abcdefabcdef.info", "example.org/hello/v2/@v/v2.0.0+incompatible.mod"} {
		if _, err := parseRequest(s); err != nil {
			f.Fatalf("the seed %s does not parse: %v", s, err)
		}
		f.Add(s)
	}
	f.Add("sumdb/sum.golang.org/lookup/github.com/!azure/x@v1.0.0")
	f.Fuzz(func(t *testing.T, rest string) {
		req, err := parseRequest(rest)
		if err != nil {
			return
		}
		_ = req.m.folder()
		if req.version == "" {
			if req.file != "list" && req.file != "@latest" {
				t.Errorf("parseRequest(%q) = %+v: a file without a version", rest, req)
			}
			return
		}
		if canonical(req.version) {
			_ = req.m.purl(req.version)
			if p := req.m.file(req.version, "."+req.ext); !strings.HasPrefix(p, req.m.esc+"/@v/") {
				t.Errorf("m.file(%q) = %q", req.version, p)
			}
		}
	})
}

// FuzzVersionList reads an upstream's version list (@v/list) as a remote does (parseList), and picks @latest from it.
func FuzzVersionList(f *testing.F) {
	f.Add([]byte("v1.2.0\nv1.10.0\nv2.0.0-rc1\nv1.9.9-0.20260101000000-abcdefabcdef\n"))
	f.Add([]byte("v0.0.0-20260101000000-abcdefabcdef\r\nv2.0.0+incompatible\nmaster\n\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		vs := parseList(b)
		if latest := pickLatest(vs); (latest == "") != (len(vs) == 0) || (latest != "" && !slices.Contains(vs, latest)) {
			t.Errorf("pickLatest(%q) = %q", vs, latest)
		}
	})
}

// fuzzDriver is a storage driver over memory, for a blob store that parsers read uploads from.
type fuzzDriver struct {
	mu sync.Mutex
	m  map[string][]byte
}

func (d *fuzzDriver) Put(_ context.Context, key string, r io.Reader) (int64, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return 0, err
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m[key] = b
	return int64(len(b)), nil
}

func (d *fuzzDriver) Get(_ context.Context, key string, offset, length int64) (io.ReadCloser, error) {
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

func (d *fuzzDriver) Stat(_ context.Context, key string) (storage.Info, error) {
	d.mu.Lock()
	defer d.mu.Unlock()
	b, ok := d.m[key]
	if !ok {
		return storage.Info{}, storage.ErrNotFound
	}
	return storage.Info{Key: key, Size: int64(len(b))}, nil
}

func (d *fuzzDriver) Move(_ context.Context, src, dst string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	d.m[dst] = d.m[src]
	delete(d.m, src)
	return nil
}

func (d *fuzzDriver) Delete(_ context.Context, key string) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	delete(d.m, key)
	return nil
}

func (d *fuzzDriver) List(context.Context, string, func(storage.Info) error) error { return nil }

func (d *fuzzDriver) Ping(context.Context) error { return nil }
