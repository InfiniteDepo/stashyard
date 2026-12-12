// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"testing"

	"github.com/infinitedepo/stashyard/internal/formats/rpm/rpmtest"
)

func FuzzReadPackage(f *testing.F) {
	f.Add([]byte{0xed, 0xab, 0xee, 0xdb, 3, 0, 0, 0})
	for _, pkg := range [][]byte{
		rpmtest.Build(tags("hello", "1.0", "1.el9", "x86_64"), []byte("payload")),
		rpmtest.Build(tags("hello", "1.0", "1", "noarch"), nil),
	} {
		if _, err := readPackage(bytes.NewReader(pkg)); err != nil {
			f.Fatalf("the seed package does not read: %v", err)
		}
		f.Add(pkg)
	}
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readPackage(bytes.NewReader(b)) })
}

func FuzzParseRepomd(f *testing.F) {
	f.Add([]byte(`<repomd><data type="primary"><location href="repodata/primary.xml.gz"/></data></repomd>`))
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = parseRepomd(b) })
}
