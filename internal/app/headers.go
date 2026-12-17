// SPDX-License-Identifier: Apache-2.0

package app

import (
	"net/http"
	"strings"
)

// hstsValue is the Strict-Transport-Security header: a year, subdomains included.
const hstsValue = "max-age=31536000; includeSubDomains"

// securityHeaders sets, on every response, X-Content-Type-Options: nosniff (a browser never reads a response as
// another type than the one it is served as, whichever handler wrote it) and, when the server is reached over
// https (the request came over TLS, or server.publicURL is https, as behind a TLS-terminating proxy), HSTS.
func securityHeaders(h http.Handler, publicURL string) http.Handler {
	https := strings.HasPrefix(strings.ToLower(publicURL), "https://")
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		if https || r.TLS != nil {
			hd.Set("Strict-Transport-Security", hstsValue)
		}
		h.ServeHTTP(w, r)
	})
}
