// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"testing"
)

func FuzzReadPackage(f *testing.F) {
	f.Add([]byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0})
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readPackage(bytes.NewReader(b)) })
}

func FuzzParseRepomd(f *testing.F) {
	f.Add([]byte(`<repomd><data type="primary"><location href="repodata/primary.xml.gz"/></data></repomd>`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseRepomd(b) })
}
