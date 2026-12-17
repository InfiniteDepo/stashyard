// SPDX-License-Identifier: Apache-2.0

package cocoapods

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"context"
	"io"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

const fuzzSpec = `{"name":"Lib","version":"1.0.0","summary":"s","homepage":"https://example.org","license":"MIT",` +
	`"source":{"git":"https://github.com/example-org/Lib.git","tag":"1.0.0"},"platforms":{"ios":"12.0"}}`

func fuzzTgz(f *testing.F, files map[string]string) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	for name, body := range files {
		if err := tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}); err != nil {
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

func fuzzZip(f *testing.F, files map[string]string) []byte {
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

// FuzzArchivePodspec reads an uploaded archive's podspec as an upload does, as a .tar.gz or a .zip.
func FuzzArchivePodspec(f *testing.F) {
	ctx := context.Background()
	store := blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})
	h := &handler{svc: &format.Services{}}
	read := func(b []byte, isZip bool) error {
		u, err := store.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		file := "Lib-1.0.0.tar.gz"
		if isZip {
			file = "Lib-1.0.0.zip"
		}
		spec, err := h.archivePodspec(ctx, u, "Lib", file)
		if err != nil {
			return err
		}
		return checkPodspec(spec, "Lib", "1.0.0")
	}
	for _, files := range []map[string]string{
		{"Lib.podspec.json": fuzzSpec, "Sources/Lib.swift": ""},
		{"Lib-1.0.0/Lib.podspec.json": fuzzSpec, "Lib-1.0.0/README.md": "x"},
	} {
		for _, isZip := range []bool{false, true} {
			b := fuzzTgz(f, files)
			if isZip {
				b = fuzzZip(f, files)
			}
			if err := read(b, isZip); err != nil {
				f.Fatalf("the seed archive does not read: %v", err)
			}
			f.Add(b, isZip)
		}
	}
	f.Fuzz(func(t *testing.T, b []byte, isZip bool) { _ = read(b, isZip) })
}

// FuzzPodspec reads a podspec as uploads and remotes do: checked, and its source turned into a link to fetch.
func FuzzPodspec(f *testing.F) {
	if err := checkPodspec([]byte(fuzzSpec), "Lib", "1.0.0"); err != nil {
		f.Fatal(err)
	}
	f.Add([]byte(fuzzSpec))
	for _, s := range []string{
		`{"source":{"git":"https://github.com/example-org/Lib","commit":"abc123"}}`,
		`{"source":{"http":"https://files.example.org/lib.zip","sha256":"AB","flatten":true}}`,
		`{"source":{"http":"https://pods.example.org/lib.tgz"}}`,
		`{"source":{"http":"https://files.example.org/download?id=1","type":"zip"}}`,
		`{"source":{"http":"https://files.example.org/lib.zip","headers":["X: y"]}}`,
	} {
		f.Add([]byte(s))
	}
	rp := &repo.Repository{Remote: &repo.RemoteConfig{URL: "http://pods.example.org/", FileHosts: []string{"files.example.org"}}}
	f.Fuzz(func(t *testing.T, spec []byte) {
		_ = checkPodspec(spec, "Lib", "1.0.0")
		_, _ = githubSource(spec)
		if src, ok := sourceOf(rp, "Lib", "1.0.0", spec); ok && (src.link == "" || src.file == "") {
			t.Errorf("sourceOf(%s) = %+v", spec, src)
		}
	})
}

// FuzzLists checks an upstream's plain lists (a shard's versions, all_pods.txt, deprecated_podspecs.txt).
func FuzzLists(f *testing.F) {
	for _, s := range []string{"Alamofire/5.9.1/5.10.0\n", "!ProtoCompiler\nAlamofire\nAFNetworking\nID.me WebVerify\n",
		"Specs/0/0/4/AFCategory/0.1.0/AFCategory.podspec.json\n", "<html>maintenance</html>", "a\nb \nc"} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		_, _ = listLines(b)
		_ = checkShard("da2")(b)
		_ = checkAllPods(b)
		_ = checkDeprecated(b)
		_ = hasLine(b, "Alamofire")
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
