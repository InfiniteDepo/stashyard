// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"bytes"
	"testing"
)

func FuzzReadDeb(f *testing.F) {
	f.Add([]byte("!<arch>\ndebian-binary   0           0     0     100644  4         `\n2.0\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readDeb(bytes.NewReader(b)) })
}

func FuzzParseRelease(f *testing.F) {
	f.Add([]byte("Origin: x\nSuite: stable\nSHA256:\n 0123 10 main/binary-amd64/Packages\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseRelease(b) })
}
