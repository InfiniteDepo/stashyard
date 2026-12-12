// SPDX-License-Identifier: Apache-2.0

package pub

import "testing"

func FuzzParsePubspec(f *testing.F) {
	f.Add([]byte("name: hello\nversion: 1.0.0\nenvironment:\n  sdk: '>=3.0.0 <4.0.0'\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _, _, _ = parsePubspec(b) })
}
