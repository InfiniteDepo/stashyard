// SPDX-License-Identifier: Apache-2.0

package format

import (
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// ServeArtifact streams an artifact to the client with constant memory, after the vulnerability gate allows it.
// It supports HEAD, conditional requests on the digest ETag, and single byte ranges.
// rp is the repository the client asked for (for a virtual repository, not the member holding the file): its
// vulnerability policy decides whether the download is allowed.
func ServeArtifact(w http.ResponseWriter, r *http.Request, svc *Services, rp *repo.Repository, a *artifact.Artifact) {
	if svc.Gate != nil && !svc.Gate.Guard(w, r, rp, a) {
		return
	}
	StreamArtifact(w, r, svc, a)
}

// StreamArtifact serves an artifact like ServeArtifact, for formats that have consulted the vulnerability gate
// themselves.
func StreamArtifact(w http.ResponseWriter, r *http.Request, svc *Services, a *artifact.Artifact) {
	etag := `"` + a.Digest + `"`
	h := w.Header()
	h.Set("ETag", etag)
	ct, inline := SafeContentType(a.ContentType)
	h.Set("Content-Type", ct)
	if !inline {
		h.Set("Content-Disposition", "attachment")
	}
	// Uploaded content is served from the portal's origin: a sandbox keeps any of it from running script there.
	h.Set("Content-Security-Policy", "sandbox")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Last-Modified", a.UpdatedAt.UTC().Format(http.TimeFormat))
	h.Set("Accept-Ranges", "bytes")
	h.Set("X-Checksum-Sha256", strings.TrimPrefix(a.Digest, "sha256:"))
	h.Set("Cache-Control", "private, max-age=0, must-revalidate")

	if inm := r.Header.Get("If-None-Match"); inm != "" && etagMatches(inm, etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}

	offset, length, status := int64(0), a.Size, http.StatusOK
	if rg := r.Header.Get("Range"); rg != "" && (r.Header.Get("If-Range") == "" || r.Header.Get("If-Range") == etag) {
		start, end, ok := parseRange(rg, a.Size)
		if !ok {
			h.Set("Content-Range", fmt.Sprintf("bytes */%d", a.Size))
			httpx.JSON(w, http.StatusRequestedRangeNotSatisfiable, httpx.ErrorBody{Error: "invalid range"})
			return
		}
		offset, length, status = start, end-start+1, http.StatusPartialContent
		h.Set("Content-Range", fmt.Sprintf("bytes %d-%d/%d", start, end, a.Size))
	}
	h.Set("Content-Length", strconv.FormatInt(length, 10))

	if r.Method == http.MethodHead {
		w.WriteHeader(status)
		return
	}
	var rc io.ReadCloser
	if length == 0 {
		rc = io.NopCloser(strings.NewReader(""))
	} else {
		var err error
		rc, err = svc.Blobs.Open(r.Context(), a.Digest, a.Size, offset, length)
		if err != nil {
			h.Del("Content-Length")
			h.Del("Content-Range")
			httpx.Error(w, svc.Log, err)
			return
		}
	}
	defer func() { _ = rc.Close() }()
	w.WriteHeader(status)
	if _, err := io.Copy(w, rc); err != nil {
		// Headers are sent; the client sees a truncated body, and a corrupt blob is logged loudly.
		svc.Log.Warn("download interrupted", "path", a.Path, "digest", a.Digest, "err", err)
		return
	}
	if status == http.StatusOK {
		svc.Artifacts.RecordDownload(a.ID)
	}
}

func etagMatches(header, etag string) bool {
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimSpace(t)
		if t == "*" || strings.TrimPrefix(t, "W/") == etag {
			return true
		}
	}
	return false
}

// parseRange parses a single "bytes=a-b", "bytes=a-" or "bytes=-n" range. Multiple ranges are not supported.
func parseRange(h string, size int64) (start, end int64, ok bool) {
	spec, found := strings.CutPrefix(h, "bytes=")
	if !found || strings.Contains(spec, ",") || size == 0 {
		return 0, 0, false
	}
	a, b, found := strings.Cut(spec, "-")
	if !found {
		return 0, 0, false
	}
	if a == "" {
		n, err := strconv.ParseInt(b, 10, 64)
		if err != nil || n <= 0 {
			return 0, 0, false
		}
		return max(size-n, 0), size - 1, true
	}
	s, err := strconv.ParseInt(a, 10, 64)
	if err != nil || s < 0 || s >= size {
		return 0, 0, false
	}
	e := size - 1
	if b != "" {
		v, err := strconv.ParseInt(b, 10, 64)
		if err != nil || v < s {
			return 0, 0, false
		}
		e = min(v, size-1)
	}
	return s, e, true
}

// safeTypes are media types served as stored. Anything else (text/html, image/svg+xml, types an uploader made up)
// is served as an application/octet-stream attachment, so a browser downloads it instead of rendering it.
var safeTypes = map[string]bool{
	"application/octet-stream": true, "application/gzip": true, "application/x-gzip": true, "application/zip": true,
	"application/x-tar": true, "application/zstd": true, "application/x-xz": true, "application/x-bzip2": true,
	"application/java-archive": true, "application/json": true, "application/xml": true, "text/plain": true,
	"application/pgp-signature": true, "image/png": true, "image/jpeg": true, "image/gif": true,
}

// SafeContentType returns the Content-Type to serve stored content with, and whether it may be shown inline (if
// not, serve it as an attachment).
// Vendor types (OCI manifests, Helm charts) are kept, except XML-based ones, which browsers can render as XHTML.
func SafeContentType(ct string) (string, bool) {
	mt, _, _ := strings.Cut(ct, ";")
	mt = strings.ToLower(strings.TrimSpace(mt))
	switch {
	case safeTypes[mt]:
		return ct, true
	case strings.HasPrefix(mt, "application/vnd.") && !strings.HasSuffix(mt, "+xml") && !strings.ContainsAny(mt, " \t\"<>"):
		return ct, true
	}
	return "application/octet-stream", false
}
