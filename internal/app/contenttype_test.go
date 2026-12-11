// SPDX-License-Identifier: Apache-2.0

package app_test

import "testing"

// TestUploadedContentIsNotRendered: content is served from the portal's origin, so uploads that a browser would
// render (HTML, SVG) are downloads, nothing is content-sniffed, and a sandbox keeps any of it from running script.
func TestUploadedContentIsNotRendered(t *testing.T) {
	n := cluster(t, 1)[0].url
	createRepo(t, n, `{"name":"files","format":"generic","kind":"local","anonymousRead":true}`)
	for path, ct := range map[string]string{"page.html": "text/html", "pic.svg": "image/svg+xml", "data.json": "application/json"} {
		mustDo(t, 201, "PUT", n+"/generic/files/"+path, "<script>alert(1)</script>", with(admin, "Content-Type", ct))
	}
	for _, path := range []string{"page.html", "pic.svg"} {
		r := mustDo(t, 200, "GET", n+"/generic/files/"+path, "", nil)
		if r.hdr.Get("Content-Type") != "application/octet-stream" || r.hdr.Get("Content-Disposition") != "attachment" ||
			r.hdr.Get("Content-Security-Policy") != "sandbox" || r.hdr.Get("X-Content-Type-Options") != "nosniff" {
			t.Errorf("%s served with %v", path, r.hdr)
		}
	}
	r := mustDo(t, 200, "GET", n+"/generic/files/data.json", "", nil)
	if r.hdr.Get("Content-Type") != "application/json" || r.hdr.Get("Content-Disposition") != "" ||
		r.hdr.Get("Content-Security-Policy") != "sandbox" {
		t.Errorf("json served with %v", r.hdr)
	}
	// Every format endpoint sends nosniff, errors included.
	if r := do(t, "GET", n+"/generic/files/missing", nil, nil); r.hdr.Get("X-Content-Type-Options") != "nosniff" {
		t.Errorf("404 served with %v", r.hdr)
	}
}
