// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"bytes"
	"testing"
)

func FuzzReadGem(f *testing.F) {
	f.Add([]byte{})
	f.Add([]byte("metadata.gz\x00"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readGem(bytes.NewReader(b)) })
}

func FuzzParseSpec(f *testing.F) {
	f.Add([]byte("--- !ruby/object:Gem::Specification\nname: hello\nversion: !ruby/object:Gem::Version\n  version: 1.0.0\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseSpec(b) })
}
