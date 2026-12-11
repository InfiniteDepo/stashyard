// SPDX-License-Identifier: Apache-2.0

// Package condatest builds small conda packages for tests.
package condatest

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	_ "embed"
	"encoding/json"
	"hash/crc32"

	"github.com/klauspost/compress/zstd"
)

// TarBz2 is fixture-1.0-0.tar.bz2, a noarch package in the legacy format (there is no bzip2 writer in Go).
//
//go:embed testdata/fixture-1.0-0.tar.bz2
var TarBz2 []byte

// Conda returns a .conda package (a zip of stored members, as conda-package-handling writes it) whose
// info/index.json is name, version, build and subdir plus extra fields, and whose payload holds content.
func Conda(name, version, build, subdir, content string, extra map[string]any) []byte {
	doc := map[string]any{"name": name, "version": version, "build": build, "build_number": 0, "subdir": subdir,
		"depends": []string{}, "license": "Apache-2.0"}
	for k, v := range extra {
		doc[k] = v
	}
	idx, _ := json.Marshal(doc)
	stem := name + "-" + version + "-" + build
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for _, m := range []struct {
		name string
		body []byte
	}{
		{"metadata.json", []byte(`{"conda_pkg_format_version": 2}`)},
		{"pkg-" + stem + ".tar.zst", tarZst("share/"+name+"/README", content)},
		{"info-" + stem + ".tar.zst", tarZst("info/index.json", string(idx))},
	} {
		w, _ := zw.CreateRaw(&zip.FileHeader{Name: m.name, Method: zip.Store, CRC32: crc32.ChecksumIEEE(m.body),
			CompressedSize64: uint64(len(m.body)), UncompressedSize64: uint64(len(m.body))})
		_, _ = w.Write(m.body)
	}
	_ = zw.Close()
	return b.Bytes()
}

func tarZst(name, body string) []byte {
	var t bytes.Buffer
	tw := tar.NewWriter(&t)
	_ = tw.WriteHeader(&tar.Header{Name: name, Mode: 0o644, Size: int64(len(body))})
	_, _ = tw.Write([]byte(body))
	_ = tw.Close()
	var z bytes.Buffer
	zw, _ := zstd.NewWriter(&z)
	_, _ = zw.Write(t.Bytes())
	_ = zw.Close()
	return z.Bytes()
}
