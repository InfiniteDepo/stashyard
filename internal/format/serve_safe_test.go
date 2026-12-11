// SPDX-License-Identifier: Apache-2.0

package format

import "testing"

func TestSafeContentType(t *testing.T) {
	for in, want := range map[string]string{
		"application/java-archive":                            "application/java-archive",
		"text/plain; charset=utf-8":                           "text/plain; charset=utf-8",
		"application/vnd.oci.image.manifest.v1+json":          "application/vnd.oci.image.manifest.v1+json",
		"application/vnd.cncf.helm.chart.content.v1.tar+gzip": "application/vnd.cncf.helm.chart.content.v1.tar+gzip",
		"text/html":                   "application/octet-stream",
		"TEXT/HTML; charset=utf-8":    "application/octet-stream",
		"image/svg+xml":               "application/octet-stream",
		"application/xhtml+xml":       "application/octet-stream",
		"application/vnd.example+xml": "application/octet-stream",
		"":                            "application/octet-stream",
	} {
		if got, inline := safeContentType(in); got != want || inline != (got == in) {
			t.Errorf("safeContentType(%q) = %q, %v", in, got, inline)
		}
	}
}
