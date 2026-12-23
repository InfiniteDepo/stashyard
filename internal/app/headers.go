// SPDX-License-Identifier: Apache-2.0

package app

import (
	"net/http"
	"strings"

	"github.com/infinitedepo/stashyard/internal/httpx"
)

// hstsValue is the Strict-Transport-Security header: a year, subdomains included.
const hstsValue = "max-age=31536000; includeSubDomains"

// securityHeaders sets, on every response, X-Content-Type-Options: nosniff (a browser never reads a response as
// another type than the one it is served as, whichever handler wrote it) and, when the server is reached over
// https (the request came over TLS, or server.publicURL is https, as behind a TLS-terminating proxy), HSTS.
//
// Responses under /api/ and /scim/ also get Cache-Control: no-store (hardening): they may hold keys, sessions and
// user data, which no browser or proxy cache should keep. It is set before the handler runs, so a handler that
// serves something cacheable sets its own.
func securityHeaders(h http.Handler, publicURL string) http.Handler {
	https := httpx.IsHTTPS(publicURL)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hd := w.Header()
		hd.Set("X-Content-Type-Options", "nosniff")
		if https || r.TLS != nil {
			hd.Set("Strict-Transport-Security", hstsValue)
		}
		if strings.HasPrefix(r.URL.Path, "/api/") || strings.HasPrefix(r.URL.Path, "/scim/") {
			hd.Set("Cache-Control", "no-store")
		}
		h.ServeHTTP(w, r)
	})
}
