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
