// SPDX-License-Identifier: Apache-2.0

package docker

import "testing"

func FuzzSplitPath(f *testing.F) {
	for _, s := range []string{"team/app/manifests/1.0", "a/blobs/sha256:00", "x/blobs/uploads/123", "tags/list/tags/list", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, p string) {
		name, _, _, ok := splitPath(p)
		if ok && name == "" {
			t.Errorf("splitPath(%q) accepted an empty name", p)
		}
	})
}

func FuzzParseChallenge(f *testing.F) {
	f.Add(`Bearer realm="https://auth.example.org/token",service="registry.example.org",scope="repository:a:pull"`)
	f.Add(`Basic realm="x"`)
	f.Fuzz(func(t *testing.T, h string) { _, _ = parseChallenge(h) })
}

const fuzzDigest = "sha256:0000000000000000000000000000000000000000000000000000000000000000"

func FuzzParseManifest(f *testing.F) {
	f.Add([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.manifest.v1+json",`+
		`"config":{"mediaType":"application/vnd.oci.image.config.v1+json","digest":"`+fuzzDigest+`","size":2},`+
		`"layers":[{"mediaType":"application/vnd.oci.image.layer.v1.tar+gzip","digest":"`+fuzzDigest+`","size":10}],`+
		`"subject":{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"`+fuzzDigest+`","size":5},`+
		`"annotations":{"org.opencontainers.image.created":"2026-01-02T00:00:00Z"}}`), "application/vnd.oci.image.manifest.v1+json")
	f.Add([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[`+
		`{"mediaType":"application/vnd.oci.image.manifest.v1+json","digest":"`+fuzzDigest+`","size":7,`+
		`"platform":{"architecture":"amd64","os":"linux"}}]}`), "application/vnd.oci.image.index.v1+json")
	f.Add([]byte(`{"schemaVersion":2,"mediaType":"application/vnd.docker.distribution.manifest.v2+json",`+
		`"config":{"mediaType":"application/vnd.docker.container.image.v1+json","digest":"`+fuzzDigest+`","size":2},"layers":[]}`),
		"application/vnd.docker.distribution.manifest.v2+json")
	f.Add([]byte(`{}`), "")
	f.Fuzz(func(t *testing.T, body []byte, contentType string) { _, _, _ = parseManifest(body, contentType) })
}
