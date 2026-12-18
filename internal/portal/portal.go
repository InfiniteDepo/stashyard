// SPDX-License-Identifier: Apache-2.0

// Package portal serves the web portal: the static build of web/ (TypeScript, React, Vite), embedded in the binary
// and served under /ui/. The portal talks only to the public REST API.
package portal

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"io/fs"
	"net/http"
	"path"
	"strconv"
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
	return handler(files)
}

// file is a build file as served: its bytes and, for text worth compressing, a gzip copy made once at startup.
type file struct {
	data, gz   []byte
	tag, gzTag string
}

// compressible are the build's text types. Its images and fonts are compressed formats already.
var compressible = map[string]bool{".js": true, ".css": true, ".html": true, ".svg": true, ".json": true,
	".txt": true, ".map": true, ".webmanifest": true}

// minCompress is the smallest file worth a gzip copy: below it, the bytes saved do not pay for the header.
const minCompress = 1024

// load reads every build file, with gzip copies of the text ones: the portal's script is ~430 KB as built and
// ~125 KB gzipped, which is seconds on a slow mobile network (docs/performance.md, "Portal").
func load(files fs.FS) (map[string]*file, error) {
	out := map[string]*file{}
	err := fs.WalkDir(files, ".", func(name string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := fs.ReadFile(files, name)
		if err != nil {
			return err
		}
		f := &file{data: data, tag: etag(data)}
		if compressible[path.Ext(name)] && len(data) >= minCompress {
			var buf bytes.Buffer
			// No name or time in the header, so every node of a release makes the same bytes and the same ETag.
			zw, _ := gzip.NewWriterLevel(&buf, gzip.BestCompression) // a valid level: no error
			_, _ = zw.Write(data)                                    // a bytes.Buffer does not fail
			if err := zw.Close(); err != nil {
				return err
			}
			if buf.Len() < len(data)*9/10 {
				f.gz = buf.Bytes()
				f.gzTag = etag(f.gz)
			}
		}
		out[name] = f
		return nil
	})
	return out, err
}

func handler(files fs.FS) http.Handler {
	built, err := load(files)
	if err != nil {
		panic(err) // an embedded file that cannot be read is a broken binary
	}
	index := built["index.html"]
	if index == nil {
		index = &file{data: []byte(notBuilt), tag: etag([]byte(notBuilt))}
	}
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := w.Header()
		h.Set("Content-Security-Policy", csp)
		h.Set("X-Content-Type-Options", "nosniff")
		h.Set("Referrer-Policy", "same-origin")
		h.Set("X-Frame-Options", "DENY")
		name := strings.TrimPrefix(path.Clean("/"+r.PathValue("path")), "/")
		if name != "" && name != "index.html" {
			if f := built[name]; f != nil {
				if strings.HasPrefix(name, "assets/") {
					// Vite puts a content hash in every asset name.
					h.Set("Cache-Control", "public, max-age=31536000, immutable")
				} else {
					h.Set("Cache-Control", "no-cache")
				}
				serve(w, r, name, f)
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
		serve(w, r, "index.html", index)
	})
}

// serve writes f, gzipped when it has a gzip copy and the client accepts gzip. Each form has its own ETag, as
// RFC 9110 requires of different representations, and a cache keys them on Accept-Encoding (Vary).
func serve(w http.ResponseWriter, r *http.Request, name string, f *file) {
	data, tag := f.data, f.tag
	if f.gz != nil {
		w.Header().Add("Vary", "Accept-Encoding")
		if acceptsGzip(r.Header.Values("Accept-Encoding")) {
			data, tag = f.gz, f.gzTag
			w.Header().Set("Content-Encoding", "gzip")
		}
	}
	w.Header().Set("ETag", tag)
	// ServeContent leaves Content-Length out when Content-Encoding is set (it allows for a writer that compresses
	// as it writes), but these bytes are compressed already and their length is known. A range or a 304 answer
	// still sets its own (or none).
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	http.ServeContent(w, r, name, time.Time{}, bytes.NewReader(data))
}

// acceptsGzip reports whether Accept-Encoding allows gzip: listed, or covered by "*", with a q-value above 0.
func acceptsGzip(values []string) bool {
	gzip, star := -1.0, -1.0
	for _, v := range values {
		for _, part := range strings.Split(v, ",") {
			coding, params, _ := strings.Cut(strings.TrimSpace(part), ";")
			q := 1.0
			for _, p := range strings.Split(params, ";") {
				if k, val, ok := strings.Cut(strings.TrimSpace(p), "="); ok && strings.EqualFold(k, "q") {
					if n, err := strconv.ParseFloat(strings.TrimSpace(val), 64); err == nil {
						q = n
					}
				}
			}
			switch strings.ToLower(strings.TrimSpace(coding)) {
			case "gzip", "x-gzip":
				gzip = q
			case "*":
				star = q
			}
		}
	}
	if gzip >= 0 {
		return gzip > 0
	}
	return star > 0
}

// etag is a strong validator from the content, so nodes of different releases behind one load balancer never
// answer 304 for each other's files (a modification time would differ per node, not per content).
func etag(data []byte) string {
	sum := sha256.Sum256(data)
	return `"` + hex.EncodeToString(sum[:16]) + `"`
}
