// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"strings"
	"testing"
)

const fuzzSpec = "--- !ruby/object:Gem::Specification\nname: hello\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\n" +
	"platform: ruby\nauthors:\n- Example Author\nsummary: hello\nlicenses:\n- MIT\ndependencies: []\n"

// fuzzGem builds a small .gem: a tar holding metadata.gz (the specification) and data.tar.gz.
func fuzzGem(f *testing.F) []byte {
	gz := func(b []byte) []byte {
		var buf bytes.Buffer
		zw := gzip.NewWriter(&buf)
		_, _ = zw.Write(b)
		_ = zw.Close()
		return buf.Bytes()
	}
	var buf bytes.Buffer
	tw := tar.NewWriter(&buf)
	for _, m := range []struct {
		name string
		body []byte
	}{{"metadata.gz", gz([]byte(fuzzSpec))}, {"data.tar.gz", gz([]byte("lib/hello.rb"))}} {
		if err := tw.WriteHeader(&tar.Header{Name: m.name, Mode: 0o444, Size: int64(len(m.body))}); err != nil {
			f.Fatal(err)
		}
		_, _ = tw.Write(m.body)
	}
	if err := tw.Close(); err != nil {
		f.Fatal(err)
	}
	return buf.Bytes()
}

func FuzzReadGem(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("metadata.gz\x00"))
	gem := fuzzGem(f)
	if _, err := readGem(bytes.NewReader(gem)); err != nil {
		f.Fatalf("the seed gem does not read: %v", err)
	}
	f.Add(gem)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readGem(bytes.NewReader(b)) })
}

func FuzzParseSpec(f *testing.F) {
	f.Add([]byte(fuzzSpec))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseSpec(b) })
}

func FuzzParseInfo(f *testing.F) {
	f.Add([]byte("---\n1.0.0 rake:>= 0|checksum:" + strings.Repeat("ab", 32) + ",ruby:>= 2.7\n1.0.1 |checksum:short\n"))
	f.Fuzz(func(t *testing.T, b []byte) {
		for k, sha := range parseInfo(b) {
			if sha != "" && (len(sha) != 64 || sha != strings.ToLower(sha)) {
				t.Errorf("parseInfo: %q has checksum %q", k, sha)
			}
		}
	})
}
