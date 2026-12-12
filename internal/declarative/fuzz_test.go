// SPDX-License-Identifier: Apache-2.0

package declarative

import "testing"

func FuzzParse(f *testing.F) {
	f.Add([]byte("repositories:\n  - name: npm-remote\n    format: npm\n    kind: remote\n    remote:\n      url: https://registry.example.org\n"))
	f.Add([]byte("{}"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = Parse(b) })
}
