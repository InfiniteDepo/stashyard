// SPDX-License-Identifier: Apache-2.0

package cran

import "testing"

func FuzzParseDCF(f *testing.F) {
	f.Add([]byte("Package: hello\nVersion: 1.0\nDepends: R (>= 3.5)\n\nPackage: other\nVersion: 2\n  continued\n"))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseDCF(b) })
}
