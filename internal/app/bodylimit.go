// SPDX-License-Identifier: Apache-2.0

package app

import (
	"net/http"
	"strings"
)

// maxAPIBody bounds the body of every request to the JSON APIs (/api/ and /scim/), whatever the endpoint does with
// it: a larger body fails as it is read (413 from the handlers that read it through httpx), so no endpoint reads more
// whatever its own checks. Artifact uploads go to the formats' paths and /artifactory/, which this leaves alone:
// each repository's local.maxUploadSize and quota bound those.
const maxAPIBody = 10 << 20

// largeAPIBodies are the API endpoints whose bodies may exceed maxAPIBody, each bounded by its own handler: build
// info (maxBuildBody, 16 MiB) and a vulnerability feed's import (an upload, up to 4 GiB).
var largeAPIBodies = map[string]bool{
	"POST /api/v1/builds":                 true,
	"POST /api/v1/vulnerabilities/import": true,
}

// limitAPIBodies caps the request body of the API endpoints at maxAPIBody.
func limitAPIBodies(h http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p := r.URL.Path
		api := strings.HasPrefix(p, "/api/") || strings.HasPrefix(p, "/scim/")
		if api && r.Body != nil && r.Body != http.NoBody && !largeAPIBodies[r.Method+" "+p] {
			r.Body = http.MaxBytesReader(w, r.Body, maxAPIBody)
		}
		h.ServeHTTP(w, r)
	})
}
