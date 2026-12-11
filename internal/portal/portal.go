// SPDX-License-Identifier: Apache-2.0

// Package portal serves the web portal: the static build of web/ (TypeScript, React, Vite), embedded in the binary
// and served under /ui/. The portal talks only to the public REST API.
package portal

import (
	"bytes"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strings"
	"time"
)

// Prefix is where the portal is served; formats are served under /<format>/, so no format may be named "ui".
const Prefix = "/ui/"

//go:embed all:dist
var dist embed.FS

// csp allows only the portal's own scripts, styles and API calls. React sets inline styles through the DOM, which
// style-src does not restrict.
const csp = "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; " +
	"connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'; object-src 'none'"

// notBuilt is served when the binary was built without the portal (go build without make web).
const notBuilt = `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Stashyard</title></head>
<body><h1>Stashyard</h1><p>This binary was built without the web portal. Run <code>make build</code>, which builds
the portal first. The REST API is at <a href="/api/v1/system/info">/api/v1</a>.</p></body></html>`

// Register adds the portal routes: the files under /ui/, the single-page app for any other path under it, and a
// redirect from / to the portal.
func Register(mux *http.ServeMux) {
	mux.Handle("GET /ui/{path...}", Handler())
	mux.HandleFunc("GET /ui", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, Prefix, http.StatusMovedPermanently) })
	mux.HandleFunc("GET /{$}", func(w http.ResponseWriter, r *http.Request) { http.Redirect(w, r, Prefix, http.StatusFound) })
}

// Handler serves the embedded build.
func Handler() http.Handler {
	files, err := fs.Sub(dist, "dist")
	if err != nil {
		panic(err) // the embed pattern guarantees the directory
	}
	index, err := fs.ReadFile(files, "index.html")
	if err != nil {
		index = []byte(notBuilt)
	}
	indexTag := etag(index)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		name := strings.TrimPrefix(path.Clean("/"+r.PathValue("path")), "/")
		if name != "" && name != "index.html" {
			if data, err := fs.ReadFile(files, name); err == nil {
				if strings.HasPrefix(name, "assets/") {
					// Vite puts a content hash in every asset name.
					h.Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					h.Set("Cache-Control", "no-cache")
				}
				h.Set("ETag", etag(data))
				http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
				return
			}
			// A missing build file is a 404. Page paths may contain dots (a repository named libs.release, a
			// user first.last), so only top-level names with an extension count as files.
			if strings.HasPrefix(name, "assets/") || (!strings.Contains(name, "/") && path.Ext(name) != "") {
				http.NotFound(w, r)
				return
			}
		}
		// Any other path is a portal page: the app routes it in the browser.
		h.Set("Cache-Control", "no-cache")
		h.Set("Content-Type", "text/html; charset=utf-8")
		h.Set("ETag", indexTag)
		http.ServeContent(w, r, "index.html", time.Time{}, bytes.NewReader(index))
	})
}

// etag is a strong validator from the content, so nodes of different releases behind one load balancer never
// answer 304 for each other's files (a modification time would differ per node, not per content).
func etag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
