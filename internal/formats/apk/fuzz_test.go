// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"bytes"
	"testing"
)

func FuzzReadPackage(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 8, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readPackage(bytes.NewReader(b)) })
}

func FuzzParsePKGINFO(f *testing.F) {
	f.Add([]byte("pkgname = hello\npkgver = 1.0-r0\narch = x86_64\ndepend = so:libc.musl-x86_64.so.1\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parsePKGINFO(bytes.NewReader(b)) })
}
