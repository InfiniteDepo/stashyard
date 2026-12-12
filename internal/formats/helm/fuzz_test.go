// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"bytes"
	"testing"
)

func FuzzReadChart(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readChart(bytes.NewReader(b)) })
}
