// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"bytes"
	"context"
	"crypto/md5"
	"encoding/hex"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func FuzzParseRef(f *testing.F) {
	for _, s := range []string{"zlib/1.3.1@_/_", "zlib/1.3.1", "hello/1.0@example/stable", "zlib", "Zlib/1.0", "_conan/1.0",
		"zlib/1.0@user", "zlib/_", "../x/1.0", "zlib/1.0@a/b/c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		r, ok := parseRef(s)
		if !ok {
			return
		}
		// A reference the server accepts is a safe four-part path, and reads back as itself.
		for _, seg := range strings.Split(r.path(), "/") {
			if seg == "" || seg == "." || seg == ".." {
				t.Errorf("parseRef(%q) = %q", s, r.path())
			}
		}
		if strings.Count(r.path(), "/") != 3 {
			t.Errorf("parseRef(%q) = %q", s, r.path())
		}
		if back, ok := parseRef(r.String()); !ok || back != r {
			t.Errorf("parseRef(%q) = %+v, which reads back as %+v, %v", s, r, back, ok)
		}
	})
}

func FuzzParseFile(f *testing.F) {
	for _, s := range []string{"hello/1.0/_/_/abc/export/conanmanifest.txt", "hello/1.0/_/_/abc/package/def/123/conaninfo.txt",
		"_conan/x", "a/b/c"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		if cf, ok := parseFile(p); ok {
			_ = cf.recipeUnit()
			_ = cf.packageUnit()
			_ = cf.versionPURL()
		}
	})
}

func FuzzParseInfo(f *testing.F) {
	f.Add("[settings]\narch=x86_64\nos=Linux\n[options]\nshared=False\n[requires]\nzlib/1.3.Z\n")
	f.Add("# comment\n[]\n[settings]\nnovalue\n=\n")
	f.Fuzz(func(t *testing.T, s string) {
		info := parseInfo(s)
		if info.Settings == nil || info.Options == nil || info.Requires == nil {
			t.Errorf("parseInfo(%q) left a nil field: %+v", s, info)
		}
	})
}

func FuzzGlobMatch(f *testing.F) {
	f.Add("zlib/1.*@_/_", "zlib/1.3.1@_/_", false)
	f.Add("*a*b*", "xaxxbx", false)
	f.Add("Z?IB", "zlib", true)
	f.Fuzz(func(t *testing.T, pattern, s string, fold bool) {
		if globMatch(pattern, s, fold) && pattern == "" && s != "" {
			t.Errorf("the empty pattern matched %q", s)
		}
		if !strings.ContainsAny(s, "*?") && !globMatch(s, s, fold) {
			t.Errorf("%q does not match itself", s)
		}
	})
}

func FuzzCheckManifest(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	check := func(b []byte, rev string) error {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		return checkManifest(ctx, u, rev)
	}
	manifest := "1700000000\nconanfile.py: 0123456789abcdef0123456789abcdef\nconanmanifest.txt: x\nexport/a: b: c\n"
	sum := md5.Sum([]byte("conanfile.py: 0123456789abcdef0123456789abcdef\nconanmanifest.txt: x\nexport/a: b: c\n"))
	rev := hex.EncodeToString(sum[:])
	if err := check([]byte(manifest), rev); err != nil {
		f.Fatalf("the seed manifest does not check: %v", err)
	}
	f.Add([]byte(manifest), rev)
	f.Add([]byte(strings.ReplaceAll(manifest, "\n", "\r\n")), rev)
	f.Add([]byte(""), "d41d8cd98f00b204e9800998ecf8427e")
	f.Fuzz(func(t *testing.T, b []byte, rev string) { _ = check(b, rev) })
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
