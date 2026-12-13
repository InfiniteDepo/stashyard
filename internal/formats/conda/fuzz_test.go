// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"bytes"
	"testing"
)

func FuzzReadIndexJSON(f *testing.F) {
	f.Add([]byte("BZh9"), true)
	f.Add([]byte("PK\x03\x04"), false)
	f.Fuzz(func(t *testing.T, b []byte, bz2 bool) {
		ext := ".conda"
		if bz2 {
			ext = ".tar.bz2"
		}
		_, _, _ = readIndexJSON(bytes.NewReader(b), ext)
	})
}

func FuzzParseCondaVersion(f *testing.F) {
	for _, s := range []string{"1.2.3", "1.0rc1", "2!1.0.post1", "1.0_dev", ""} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) { _, _ = parseCondaVersion(s) })
}
