// SPDX-License-Identifier: Apache-2.0

package puppet

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

const fuzzMetadata = `{"name":"corp-tools","version":"1.0.0","author":"corp","license":"Apache-2.0",` +
	`"dependencies":[{"name":"puppetlabs/stdlib","version_requirement":">= 9.0.0 < 10.0.0"}]}`

// fuzzModule is a module archive with the files given, in that order.
func fuzzModule(f testing.TB, files ...[2]string) []byte {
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

func fuzzSeeds(f testing.TB) [][]byte {
	return [][]byte{
		fuzzModule(f, [2]string{"corp-tools-1.0.0/README.md", "x"}, [2]string{"corp-tools-1.0.0/metadata.json", fuzzMetadata},
			[2]string{"corp-tools-1.0.0/manifests/init.pp", "class tools {}"}),
		fuzzModule(f, [2]string{"./corp-tools-1.0.0/metadata.json", fuzzMetadata}, [2]string{"corp-tools-1.0.0/files/metadata.json", "{}"}),
	}
}

func FuzzReadMetadata(f *testing.F) {
	for _, b := range fuzzSeeds(f) {
		if m, err := readMetadata(bytes.NewReader(b)); err != nil || string(m) != fuzzMetadata {
			f.Fatalf("the seed archive does not read: %q, %v", m, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, err := readMetadata(bytes.NewReader(b))
		if err == nil && len(m) > maxMetadataJSON {
			t.Errorf("readMetadata read %d bytes", len(m))
		}
	})
}

// FuzzUploadedMetadata reads an uploaded module's metadata.json as a publish does.
func FuzzUploadedMetadata(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	read := func(b []byte) (mod, string, error) {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return mod{}, "", err
		}
		defer u.Discard(ctx)
		m, v, _, _, err := uploadedMetadata(ctx, u)
		return m, v, err
	}
	for _, b := range fuzzSeeds(f) {
		if m, v, err := read(b); err != nil || m != (mod{"corp", "tools"}) || v != "1.0.0" {
			f.Fatalf("the seed archive does not read: %v %q %v", m, v, err)
		}
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		m, v, err := read(b)
		if err != nil {
			return
		}
		// A release the publish accepts names a file the download path reads back.
		if back, bv, ok := parseSlug(m.slug(v)); !ok || back != m || bv != v {
			t.Errorf("%s %s is stored as %s, which reads as %v %q %v", m, v, m.slug(v), back, bv, ok)
		}
	})
}

func FuzzParseSlug(f *testing.F) {
	for _, s := range []string{"puppetlabs-stdlib-9.6.0", "corp-with_under-1.0.0-rc.1", "corp-name-1.0", "corp-Name-1.0.0",
		"corp-_name-1.0.0", "corp-name", "", "a-b-1.0.0+build.1"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		m, v, ok := parseSlug(s)
		if ok && !strings.EqualFold(m.slug(v), s) || ok && m.owner != strings.ToLower(m.owner) {
			t.Errorf("parseSlug(%q) = %v %q", s, m, v)
		}
		if ok && (m.archivePath(v) != m.owner+"/"+m.name+"/"+m.slug(v)+".tar.gz") {
			t.Errorf("parseSlug(%q) stores at %s", s, m.archivePath(v))
		}
	})
}

// FuzzUpstreamLink resolves an upstream's pagination link, which must stay on its host.
func FuzzUpstreamLink(f *testing.F) {
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "https://forge.example.org"}}
	for _, l := range []string{"/v3/releases?module=a-b&offset=100", "https://registry.example.org/x",
		"http://forge.example.org/x", "//registry.example.org/x", "/\\registry.example.org/x", "/@registry.example.org"} {
		f.Add(l)
	}
	f.Fuzz(func(t *testing.T, link string) {
		u, err := upstreamLink(rp, link)
		if err != nil {
			return
		}
		// What is fetched is the result as a URL: on the upstream's scheme and host.
		if p, perr := url.Parse(u); perr != nil || p.Scheme != "https" || p.Host != "forge.example.org" {
			t.Errorf("upstreamLink(%q) = %q, not on https://forge.example.org", link, u)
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
