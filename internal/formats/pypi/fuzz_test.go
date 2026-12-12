// SPDX-License-Identifier: Apache-2.0

package pypi

import "testing"

func FuzzParsePage(f *testing.F) {
	const page = "https://pypi.example.org/simple/hello/"
	f.Add([]byte(`<!DOCTYPE html><html><body><a href="../../packages/hello-1.0.tar.gz#sha256=`+
		`0000000000000000000000000000000000000000000000000000000000000000" data-requires-python="&gt;=3.8">hello-1.0.tar.gz</a>`+
		`<a href="https://files.example.org/hello-1.0-py3-none-any.whl" data-yanked="">x</a></body></html>`), "text/html")
	f.Add([]byte(`{"meta":{"api-version":"1.1"},"name":"hello","files":[{"filename":"hello-1.0.tar.gz",`+
		`"url":"https://files.example.org/hello-1.0.tar.gz","hashes":{"sha256":"00"},"requires-python":">=3.8",`+
		`"yanked":false}]}`), "application/vnd.pypi.simple.v1+json")
	f.Fuzz(func(t *testing.T, body []byte, contentType string) {
		_, _ = parsePage(page, "hello", body, contentType)
	})
}
