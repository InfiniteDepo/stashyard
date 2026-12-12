// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"bytes"
	"testing"
)

func FuzzReadChart(f *testing.F) {
	f.Add([]byte{0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 0xff})
	chart := tgz(f, map[string]string{
		"hello/Chart.yaml":  "apiVersion: v2\nname: hello\nversion: 1.0.0\ndescription: says hello\n",
		"hello/values.yaml": "replicas: 1\n",
	})
	if _, err := readChart(bytes.NewReader(chart)); err != nil {
		f.Fatalf("the seed chart does not read: %v", err)
	}
	f.Add(chart)
	f.Fuzz(func(t *testing.T, b []byte) { _, _ = readChart(bytes.NewReader(b)) })
}
