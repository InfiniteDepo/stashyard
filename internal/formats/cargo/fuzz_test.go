// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

const fuzzPublishMeta = `{"name":"my-crate","vers":"1.0.0+build.1","features":{"default":["std"],"std":[],"json":["dep:serde_json"],"x":["serde?/derive"]},
	"deps":[{"name":"serde","version_req":"^1","features":["derive"],"optional":false,"default_features":true,"target":null,"kind":"normal",
	"registry":"https://github.com/rust-lang/crates.io-index","explicit_name_in_toml":null},
	{"name":"serde_json","version_req":"^1","optional":true,"default_features":true,"kind":"normal","explicit_name_in_toml":"json_lib"},
	{"name":"tempfile","version_req":"^3","default_features":true,"kind":"dev"}],"description":"d","license":"MIT","links":null,"rust_version":"1.70"}`

// FuzzIndex reads an upstream's index file for a crate as a remote does (parseIndex). testdata/fuzz/FuzzIndex
// holds a real file from index.crates.io.
func FuzzIndex(f *testing.F) {
	entry := `{"name":"my_crate","vers":"1.0.0+build.1","deps":[],"cksum":"` + strings.Repeat("ab", 32) + `","features":{},"yanked":false}`
	if ls := parseIndex([]byte(entry+"\n\n{not json}\n"), "my_crate"); len(ls) != 1 || ls[0].vers != "1.0.0" {
		f.Fatalf("the seed index does not read: %+v", ls)
	}
	f.Add([]byte(entry+"\n"), "my_crate")
	f.Fuzz(func(t *testing.T, b []byte, name string) {
		for _, l := range parseIndex(b, name) {
			if len(l.cksum) != 64 || l.vers == "" {
				t.Errorf("parseIndex kept %+v", l)
			}
		}
	})
}

// FuzzPublishMeta reads the JSON part of a cargo publish request as publish does.
func FuzzPublishMeta(f *testing.F) {
	var pm publishMeta
	if err := json.Unmarshal([]byte(fuzzPublishMeta), &pm); err != nil {
		f.Fatal(err)
	}
	if _, ok := version(pm.Vers); !ok {
		f.Fatalf("the seed's version %q is refused", pm.Vers)
	}
	if e, err := pm.toEntry(""); err != nil || len(e.Deps) != 3 || e.V != 2 {
		f.Fatalf("the seed's entry = %+v, %v", e, err)
	}
	f.Add([]byte(fuzzPublishMeta))
	f.Add([]byte(`{"name":"a","vers":"0.1.0-alpha.1","deps":[{"name":"b","version_req":"*","explicit_name_in_toml":""}]}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var pm publishMeta
		if json.Unmarshal(b, &pm) != nil {
			return
		}
		ver, ok := version(pm.Vers)
		if !validName(pm.Name) || !ok {
			return
		}
		e, err := pm.toEntry(strings.Repeat("ab", 32))
		if err != nil {
			return
		}
		if _, err := json.Marshal(meta{Entry: e, Description: truncate(pm.Description, 1000)}); err != nil {
			t.Errorf("the index entry of %s does not marshal: %v", b, err)
		}
		_ = cratePath(pm.Name, ver)
		_ = indexPath(pm.Name)
		_ = purlOf(pm.Name, ver)
	})
}

func FuzzVersion(f *testing.F) {
	for _, s := range []string{"1.0.0", "1.0.0+build", "1.0.0-alpha.1+x", "01.0.0", "1.0", "v1.0.0", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		if v, ok := version(s); ok {
			if strings.Contains(v, "+") || compareVersions(v, v) != 0 {
				t.Errorf("version(%q) = %q", s, v)
			}
		}
		if validName(s) {
			if p := indexPath(s); !strings.HasSuffix(p, strings.ToLower(s)) {
				t.Errorf("indexPath(%q) = %q", s, p)
			}
		}
	})
}

// fuzzCrate is a .crate: a gzipped tarball of my-crate-1.0.0/ with a Cargo.toml.
func fuzzCrate(f *testing.F) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range map[string]string{
		"my-crate-1.0.0/Cargo.toml": "[package]\nname = \"my-crate\"\nversion = \"1.0.0\"\n",
		"my-crate-1.0.0/src/lib.rs": "",
	} {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))}); err != nil {
			f.Fatal(err)
		}
		_, _ = tw.Write([]byte(body))
	}
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

func FuzzCheckCrate(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	check := func(b []byte) error {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		return checkCrate(ctx, u, "my-crate-1.0.0/")
	}
	crate := fuzzCrate(f)
	if err := check(crate); err != nil {
		f.Fatalf("the seed crate does not check: %v", err)
	}
	f.Add(crate)
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) { _ = check(b) })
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
