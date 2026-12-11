// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"strings"
	"testing"
)

func TestWithoutForeignLayers(t *testing.T) {
	d := func(s string) string { return "sha256:" + strings.Repeat(s, 64) }
	raw := []byte(`{"schemaVersion":2,"mediaType":"` + mediaDockerManifest + `",
		"config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"` + d("c") + `","size":1},
		"layers":[{"mediaType":"application/vnd.docker.image.rootfs.foreign.diff.tar.gzip","digest":"` + d("f") + `",
		"size":1,"urls":["https://registry.example.org/base"]},
		{"mediaType":"application/vnd.docker.image.rootfs.diff.tar.gzip","digest":"` + d("a") + `","size":1}]}`)
	man, meta, err := parseManifest(raw, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(meta.Blobs) != 2 {
		t.Fatalf("blobs %v: foreign layers are not blobs here", meta.Blobs)
	}
	out, err := withoutForeignLayers(raw, man)
	if err != nil {
		t.Fatal(err)
	}
	got, _, err := parseManifest(out, "")
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Layers) != 1 || got.Layers[0].Digest != d("a") || got.Config.Digest != d("c") {
		t.Errorf("layers %+v config %+v", got.Layers, got.Config)
	}
	if plain := []byte(`{"schemaVersion":2,"mediaType":"` + mediaOCIManifest + `","layers":[]}`); string(must(withoutForeignLayers(plain, &manifest{}))) != string(plain) {
		t.Error("a manifest without foreign layers changed")
	}
	if _, _, err := parseManifest([]byte(`{"schemaVersion":1}`), "application/vnd.docker.distribution.manifest.v1+prettyjws"); err == nil {
		t.Error("schema 1 manifest accepted")
	}
}

func must(b []byte, err error) []byte {
	if err != nil {
		panic(err)
	}
	return b
}
