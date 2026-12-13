// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha1" // #nosec G505 -- npm's shasum
	"crypto/sha512"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"io"
	"strconv"
	"strings"
	"sync"
	"testing"

	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/storage"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

// fuzzTarball is a small npm tarball: package/package.json.
func fuzzTarball(f *testing.F) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	tw := tar.NewWriter(zw)
	body := []byte(`{"name":"hello","version":"1.0.0","license":"MIT"}`)
	if err := tw.WriteHeader(&tar.Header{Name: "package/package.json", Mode: 0o644, Size: int64(len(body))}); err != nil {
		f.Fatal(err)
	}
	_, _ = tw.Write(body)
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

// fuzzPublish is the document npm publish sends for hello@1.0.0 with tgz attached.
func fuzzPublish(tgz []byte) []byte {
	s1, s512 := sha1.Sum(tgz), sha512.Sum512(tgz) // #nosec G401 -- npm's shasum
	return []byte(`{"_id":"hello","name":"hello","description":"says hello","dist-tags":{"latest":"1.0.0","next":"1.0.0"},` +
		`"versions":{"1.0.0":{"name":"hello","version":"1.0.0","license":"MIT","deprecated":"use 2",` +
		`"dist":{"shasum":"` + hex.EncodeToString(s1[:]) + `","integrity":"sha512-` + base64.StdEncoding.EncodeToString(s512[:]) +
		`","tarball":"http://localhost/hello/-/hello-1.0.0.tgz"}}},"readme":"x",` +
		`"_attachments":{"hello-1.0.0.tgz":{"content_type":"application/octet-stream","data":"` +
		base64.StdEncoding.EncodeToString(tgz) + `","length":` + strconv.Itoa(len(tgz)) + `}}}`)
}

func FuzzParsePublish(f *testing.F) {
	ctx := context.Background()
	h := &handler{svc: &format.Services{Blobs: blob.NewStore(nil, &fuzzDriver{m: map[string][]byte{}})}}
	seed := fuzzPublish(fuzzTarball(f))
	body, atts, err := h.parsePublish(ctx, bytes.NewReader(seed), 1<<20)
	if err != nil || body.Name != "hello" || len(atts) != 1 || len(body.Versions) != 1 {
		f.Fatalf("the seed publish does not parse: %+v %v %v", body, atts, err)
	}
	for _, a := range atts {
		if err := checkIntegrity(a, "", "sha512-"+base64.StdEncoding.EncodeToString(a.sha512)); err != nil {
			f.Fatal(err)
		}
		a.upload.Discard(ctx)
	}
	f.Add(seed)
	f.Add([]byte(`{"name":"hello","_rev":"1-abc","versions":{"1.0.0":{"name":"hello","version":"1.0.0","deprecated":"no"}}}`))
	f.Add([]byte(`{"_attachments":{"a.tgz":{"data":"!!"}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		body, atts, err := h.parsePublish(ctx, bytes.NewReader(b), 1<<20)
		defer func() {
			for _, a := range atts {
				a.upload.Discard(ctx)
			}
		}()
		if err != nil {
			return
		}
		for tag := range body.DistTags {
			_ = validTag(tag)
		}
		// What publish and update do with the version documents, past the same checks.
		for v, doc := range body.Versions {
			_, _, _ = deprecation(doc, doc)
			var vd versionDoc
			if json.Unmarshal(doc, &vd) != nil || vd.Version != v || vd.Name != body.Name || v == "" || validTag(v) {
				continue
			}
			_ = licensesOf(vd.License)
			if a := atts[baseName(body.Name)+"-"+v+".tgz"]; a != nil {
				_ = checkIntegrity(a, vd.Dist.Shasum, vd.Dist.Integrity)
			}
			_, _ = withTarball(doc, "")
		}
	})
}

// FuzzPackument reads an upstream packument as remotePackument does and renders it.
func FuzzPackument(f *testing.F) {
	f.Add([]byte(`{"name":"hello","dist-tags":{"latest":"1.0.0","beta":"2.0.0-beta.1","gone":"9.9.9"},` +
		`"versions":{"1.0.0":{"name":"hello","version":"1.0.0","dist":{"tarball":"https://registry.example.org/hello/-/hello-1.0.0.tgz"}},` +
		`"2.0.0-beta.1":{"name":"hello","version":"2.0.0-beta.1","dist":"x"}},"time":{"created":"2026-01-01T00:00:00Z","1.0.0":"2026-01-01T00:00:00Z"}}`))
	f.Add([]byte(`{"name":"@scope/pkg","versions":{"1.0.0":{}}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		var doc upstreamDoc
		if json.Unmarshal(b, &doc) != nil || !validName(doc.Name) {
			return
		}
		pk := newPackument(doc.Name)
		for v, d := range doc.Versions {
			pk.Versions[v] = d
		}
		for k, v := range doc.DistTags {
			pk.DistTags[k] = v
		}
		for k, v := range doc.Time {
			pk.Times[k] = v
		}
		pk.fixTags()
		if len(pk.Versions) > 0 && pk.Versions[pk.DistTags["latest"]] == nil {
			t.Errorf("latest is %q, not a version", pk.DistTags["latest"])
		}
		_, _ = pk.render("https://stashyard.example.org/npm/r")
		for v := range doc.Versions {
			_, _ = versionOfFile(doc.Name, baseName(doc.Name)+"-"+v+".tgz", doc.Versions)
		}
	})
}

// FuzzNames covers what the server reads from request paths and upstream links.
func FuzzNames(f *testing.F) {
	for _, s := range []string{"hello/-/hello-1.0.0.tgz", "@scope/pkg/latest", "@scope", "package/@a/b/dist-tags/next",
		"https://registry.example.org/a/-/a-1.0.0.tgz", "/a/-/a-1.0.0.tgz", "sha512-AAAA sha1-AAAA"} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		name, tail, ok := splitName(strings.Split(s, "/"))
		if ok && name == "" {
			t.Errorf("splitName(%q) accepted an empty name", s)
		}
		if ok && len(tail) > 0 {
			_, _ = versionOfFile(name, tail[len(tail)-1], map[string]json.RawMessage{})
		}
		_ = validTag(s)
		_ = blobChecksums(s, s)
		_, _ = tarballURL("https://mirror.example.org/npm", s)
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
