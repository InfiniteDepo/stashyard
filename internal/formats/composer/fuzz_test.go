// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"archive/zip"
	"bytes"
	"testing"
)

// Fuzz targets for parsers of untrusted input (requirements §13, layer 10): they must never panic or hang.

func fuzzZip(f *testing.F, files map[string]string) []byte {
	var b bytes.Buffer
	zw := zip.NewWriter(&b)
	for n, c := range files {
		w, err := zw.Create(n)
		if err != nil {
			f.Fatal(err)
		}
		_, _ = w.Write([]byte(c))
	}
	if err := zw.Close(); err != nil {
		f.Fatal(err)
	}
	return b.Bytes()
}

func FuzzReadComposerJSON(f *testing.F) {
	for _, files := range []map[string]string{
		{"composer.json": `{"name":"acme/hello","version":"1.0.0","require":{"php":">=8"}}`, "src/Hello.php": "<?php"},
		{"acme-hello-abc123/composer.json": `{"name":"acme/hello"}`, "acme-hello-abc123/src/Hello.php": "<?php"},
	} {
		b := fuzzZip(f, files)
		if doc, err := readComposerJSON(bytes.NewReader(b), int64(len(b))); err != nil || str(doc, "name") != "acme/hello" {
			f.Fatalf("the seed archive does not read: %v, %v", doc, err)
		}
		f.Add(b)
	}
	f.Add([]byte("PK\x05\x06\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00"))
	f.Fuzz(func(t *testing.T, b []byte) {
		doc, err := readComposerJSON(bytes.NewReader(b), int64(len(b)))
		if err != nil {
			return
		}
		_ = str(doc, "name")
		_, _ = normalizeVersion(str(doc, "version"))
	})
}

// FuzzVersions reads an upstream's metadata document (p2/<vendor>/<name>.json) as the remote does.
func FuzzVersions(f *testing.F) {
	f.Add([]byte(`{"minified":"composer/2.0","packages":{"acme/lib":[
		{"name":"acme/lib","version":"2.0.0","description":"d","require":{"php":">=8"},"dist":{"type":"zip","url":"https://x/2.zip","reference":"0123abcd"}},
		{"version":"1.0.0","require":"__unset","dist":{"type":"zip","url":"https://x/1.zip"}},
		{"version":"0.9.0","description":"old"}]}}`))
	f.Add([]byte(`{"packages":{"acme/lib":[{"name":"acme/lib","version":"dev-main","dist":{"url":"https://x/a b.zip","reference":"not a ref/"}},` +
		`{"name":"acme/lib","version":"0.1.0"}]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		vs, err := versions(b, "acme/lib")
		if err != nil {
			return
		}
		for _, v := range vs {
			ver := str(v, "version")
			_ = isDev(ver)
			if _, ok := normalizeVersion(ver); !ok {
				continue
			}
			if d, ok := distOf(v); ok {
				if k := distKey(ver, d); keyRE.MatchString(ver) && !keyRE.MatchString(k) && len(ver) < 100 {
					t.Errorf("distKey(%q, %+v) = %q", ver, d, k)
				}
			}
		}
	})
}

func FuzzNormalizeVersion(f *testing.F) {
	for _, v := range []string{"1.0", "v1.2.3", "1.0.0-beta1", "2.1.0-RC2", "1.0.0a1", "1.0.0-p2", "1.0.0-dev", "dev-main",
		"1.x-dev", "2.0.x-dev", "feature-dev", "1.0.0+build.5", "1.0.0-stable", "20261211", "latest", "1.0.0-beta-gamma"} {
		f.Add(v)
	}
	f.Fuzz(func(t *testing.T, v string) {
		n, ok := normalizeVersion(v)
		if ok && n == "" {
			t.Errorf("normalizeVersion(%q) accepted it as empty", v)
		}
		_ = isDev(v)
	})
}
