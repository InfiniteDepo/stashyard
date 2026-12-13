// SPDX-License-Identifier: Apache-2.0

package ansible

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/url"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

const fuzzManifest = `{"collection_info":{"namespace":"corp","name":"tools","version":"1.0.0","dependencies":{"community.general":">=1.0.0"}},` +
	`"file_manifest_file":{"name":"FILES.json","ftype":"file","chksum_type":"sha256","chksum_sha256":"00"},"format":1}`

// fuzzCollection is a collection archive: MANIFEST.json and other files at its root, in the order given.
func fuzzCollection(f *testing.F, files ...[2]string) []byte {
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	tw := tar.NewWriter(zw)
	for _, file := range files {
		if err := tw.WriteHeader(&tar.Header{Name: file[0], Mode: 0o644, Size: int64(len(file[1])), Typeflag: tar.TypeReg}); err != nil {
			f.Fatal(err)
		}
		_, _ = tw.Write([]byte(file[1]))
	}
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return b.Bytes()
}

func fuzzSeeds(f *testing.F) [][]byte {
	return [][]byte{
		fuzzCollection(f, [2]string{"README.md", "x"}, [2]string{"MANIFEST.json", fuzzManifest}, [2]string{"FILES.json", "{}"}),
		fuzzCollection(f, [2]string{"./MANIFEST.json", fuzzManifest}, [2]string{"plugins/modules/x.py", ""}),
	}
}

func FuzzReadManifest(f *testing.F) {
	for _, b := range fuzzSeeds(f) {
		if m, err := readManifest(bytes.NewReader(b)); err != nil || string(m) != fuzzManifest {
			f.Fatalf("the seed archive does not read: %q, %v", m, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := readManifest(bytes.NewReader(b))
		if err == nil && len(m) > maxManifest {
			t.Errorf("readManifest read %d bytes", len(m))
		}
	})
}

// FuzzUploadedManifest reads an uploaded collection's MANIFEST.json as an upload does.
func FuzzUploadedManifest(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	read := func(b []byte) (coll, string, error) {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return coll{}, "", err
		}
		defer u.Discard(ctx)
		c, v, _, err := uploadedManifest(ctx, u)
		return c, v, err
	}
	for _, b := range fuzzSeeds(f) {
		if c, v, err := read(b); err != nil || c != (coll{"corp", "tools"}) || v != "1.0.0" {
			f.Fatalf("the seed archive does not read: %v %q %v", c, v, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		c, v, err := read(b)
		if err != nil {
			return
		}
		// A collection the upload accepts names a file the download path reads back.
		if back, bv, ok := parseFilename(c.filename(v)); !ok || back != c || bv != v {
			t.Errorf("%s %s is stored as %s, which reads as %v %q %v", c, v, c.filename(v), back, bv, ok)
		}
	})
}

func FuzzParseFilename(f *testing.F) {
	for _, s := range []string{"community-general-14.1.0.tar.gz", "ns-with_under-1.0.0-rc.1.tar.gz", "ns-name-1.0.tar.gz",
		"NS-name-1.0.0.tar.gz", "_ns-name-1.0.0.tar.gz", "ns-name.tar.gz", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		c, v, ok := parseFilename(s)
		if ok && c.filename(v) != s {
			t.Errorf("parseFilename(%q) = %v %q", s, c, v)
		}
	})
}

// FuzzSameHost resolves an upstream's pagination link, which must stay on its host.
func FuzzSameHost(f *testing.F) {
	const base = "https://galaxy.example.org/api/v3/collections/a/b/versions/?limit=100"
	for _, l := range []string{"/api/v3/plugin/x/versions/?limit=100&offset=100", "https://registry.example.org/x",
		"http://galaxy.example.org/x", "//registry.example.org/x"} {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, link string) {
		u, err := sameHost(base, link)
		if err != nil {
			return
		}
		// What is fetched is the result as a URL: on the upstream's scheme and host, with any path (even none).
		if p, perr := url.Parse(u); perr != nil || p.Scheme != "https" || p.Host != "galaxy.example.org" {
			t.Errorf("sameHost(%q) = %q, not on https://galaxy.example.org", link, u)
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
