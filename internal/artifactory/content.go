// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Files: GET, HEAD, PUT and DELETE of /artifactory/<key>/<path> (ADR 0020, rollout step 3).
//
// Every request is checked for read access to the repository and the path first: one the caller may not read answers
// exactly like one that does not exist (notFound), whatever the method. Only then does the request go on, and for
// generic and maven repositories it goes through the format's own handler, the very one serving /<format>/<repo>/, so
// version policy, overwrite rules, size limits, quotas, the vulnerability gate, metrics, hooks and audit are the
// native ones. A missing deploy or delete permission then answers 403, as the handler does: the caller already knows
// the repository exists.

// delegated are the formats whose files are served, deployed and deleted here through their handlers: their client
// paths are their stored paths.
var delegated = map[string]bool{"generic": true, "maven": true}

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles) when serving cached files.
const maxVirtualDepth = 5

// API is how audit entries of requests under the prefix are marked ("api": "artifactory").
const API = "artifactory"

// Checksum headers.
const (
	headerSHA1     = "X-Checksum-Sha1"
	headerMD5      = "X-Checksum-Md5"
	headerSHA256   = "X-Checksum-Sha256"
	headerChecksum = "X-Checksum"
	headerDeploy   = "X-Checksum-Deploy"
	headerExplode  = "X-Explode-Archive"
)

// Errors of file requests. Their messages depend only on the request, never on what is stored.
var (
	errExplode = httpx.Public(fmt.Errorf("%w: %s is not supported: upload the archive's files one by one",
		httpx.ErrBadRequest, headerExplode))
	errMultiValued = httpx.Public(fmt.Errorf("%w: multi-valued properties are not supported yet: give each "+
		"property one value (a literal ',' is %%2C)", httpx.ErrBadRequest))
	errParamsNotLast = httpx.Public(fmt.Errorf("%w: matrix parameters (;key=value) must come at the end of the path "+
		"(a literal ';' in a name is %%3B)", httpx.ErrBadRequest))
	errParamsMethod = httpx.Public(fmt.Errorf("%w: matrix parameters (;key=value) are accepted on deploy (PUT) only",
		httpx.ErrBadRequest))
	errEncodedSlash = httpx.Public(fmt.Errorf("%w: an encoded '/' (%%2F) is not allowed in a path segment",
		httpx.ErrBadRequest))
	errBadEscape  = httpx.Public(fmt.Errorf("%w: the path is not validly percent-encoded", httpx.ErrBadRequest))
	errFolderPut  = httpx.Public(fmt.Errorf("%w: folders are not stored: deploy files", httpx.ErrBadRequest))
	errRootDelete = httpx.Public(fmt.Errorf("%w: deleting all of a repository is not supported here: delete a "+
		"folder inside it", httpx.ErrBadRequest))
	errCacheWrite = httpx.Public(fmt.Errorf("%w: a remote repository's cache is filled from its upstream: "+
		"it takes no deploys or deletes", httpx.ErrMethod))
	// errChecksumSHA256 answers a checksum deploy with no sha256: SHA-1 and MD5 collisions can be made on purpose, so
	// no file is deployed by them (ADR 0020, "Checksum deploy is not an oracle"). Clients then send the content.
	errChecksumSHA256 = httpx.Public(fmt.Errorf("%w: checksum deploy needs the file's SHA-256 (X-Checksum-Sha256, or "+
		"a 64-character X-Checksum); no file is deployed by its SHA-1 or MD5: send the content", httpx.ErrNotFound))
	// errChecksumUnknown is the same answer for a blob that is not stored and one that backs no file the caller may
	// read.
	errChecksumUnknown = httpx.Public(fmt.Errorf("%w: checksum deploy: no file with this SHA-256 found: send the "+
		"content", httpx.ErrNotFound))
)

// fileRequest is a parsed /artifactory/<key>/<path>[;params].
type fileRequest struct {
	key  string
	path string // decoded, without a trailing '/'; "" for the repository's root
	// folder is set when the path ended with '/'.
	folder bool
	// props are the matrix parameters; nil when none were given.
	props map[string]string
}

// parseFile parses p, the escaped path under the prefix (starting with '/'), as ADR 0020 says: an unescaped ';'
// starts matrix parameters, which must come last; every segment is decoded once, and an encoded '/' is refused. It
// returns nil for a path naming no repository key.
func parseFile(p string) (*fileRequest, error) {
	p = strings.TrimPrefix(p, "/")
	p, params, hasParams := strings.Cut(p, ";")
	if hasParams && strings.Contains(params, "/") {
		return nil, errParamsNotLast
	}
	rawKey, rest, _ := strings.Cut(p, "/")
	if rawKey == "" {
		return nil, nil
	}
	key, err := segment(rawKey)
	if err != nil {
		return nil, err
	}
	f := &fileRequest{key: key, folder: strings.HasSuffix(rest, "/")}
	rest = strings.TrimSuffix(rest, "/")
	if rest != "" {
		segs := strings.Split(rest, "/")
		for i, s := range segs {
			if segs[i], err = segment(s); err != nil {
				return nil, err
			}
		}
		f.path = strings.Join(segs, "/")
		if err := artifact.ValidatePath(f.path); err != nil {
			return nil, err
		}
	}
	if hasParams {
		if f.props, err = matrixParams(params); err != nil {
			return nil, err
		}
	}
	return f, nil
}

// segment decodes one escaped path segment.
func segment(s string) (string, error) {
	if strings.Contains(strings.ToLower(s), "%2f") {
		return "", errEncodedSlash
	}
	d, err := url.PathUnescape(s)
	if err != nil {
		return "", errBadEscape
	}
	return d, nil
}

// matrixParams parses ;-separated key=value pairs, each encoded as the JFrog CLI encodes them (url.QueryEscape: '+'
// is a space). A value list (an unescaped ',') or a key given twice is a multi-valued property, refused in v1.
func matrixParams(s string) (map[string]string, error) {
	props := map[string]string{}
	for pair := range strings.SplitSeq(s, ";") {
		if pair == "" {
			continue // jf ends the list with ';'
		}
		k, v, _ := strings.Cut(pair, "=")
		if strings.Contains(v, ",") {
			return nil, errMultiValued
		}
		key, err := url.QueryUnescape(k)
		if err != nil {
			return nil, errBadEscape
		}
		value, err := url.QueryUnescape(v)
		if err != nil {
			return nil, errBadEscape
		}
		if _, dup := props[key]; dup {
			return nil, errMultiValued
		}
		props[key] = value
	}
	if err := artifact.ValidateProperties(props); err != nil {
		return nil, err
	}
	return props, nil
}

// file serves GET, HEAD, PUT and DELETE of a file or folder; p is the escaped path under the prefix.
func (h *Handler) file(w http.ResponseWriter, r *http.Request, p string) {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodPut, http.MethodDelete:
	default:
		w.Header().Set("Allow", "GET, HEAD, PUT, DELETE")
		writeError(w, http.StatusMethodNotAllowed, "method not allowed")
		return
	}
	// What only the request decides comes first: it answers the same whatever is stored.
	f, err := parseFile(p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if f == nil {
		h.fail(w, errNotFound)
		return
	}
	if f.props != nil && r.Method != http.MethodPut {
		h.fail(w, errParamsMethod)
		return
	}
	if r.Method == http.MethodPut && isTrue(r.Header.Get(headerExplode)) {
		h.fail(w, errExplode)
		return
	}
	principal, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	rp, err := h.readableAt(r, principal, f.key, f.path)
	if err != nil {
		h.fail(w, err)
		return
	}
	if rp == nil {
		h.notFound(w, principal)
		return
	}
	r = r.WithContext(audit.WithAPI(r.Context(), API))
	cache := h.cacheKey(f.key, rp)
	switch r.Method {
	case http.MethodGet, http.MethodHead:
		h.download(w, r, f, rp, cache)
	case http.MethodPut:
		h.deploy(w, r, principal, f, rp, cache)
	default:
		h.remove(w, r, f, rp, cache)
	}
}

func isTrue(s string) bool { b, _ := strconv.ParseBool(s); return b }

// download serves a file: through the format's handler for generic and maven repositories (a remote fetches from its
// upstream as on its native path), and from what is stored for the others and for <remote>-cache keys.
func (h *Handler) download(w http.ResponseWriter, r *http.Request, f *fileRequest, rp *repo.Repository, cache bool) {
	if f.path == "" || f.folder {
		h.fail(w, fmt.Errorf("%w: folders have no content: use a file's path", httpx.ErrNotFound))
		return
	}
	cw := &capture{ResponseWriter: w, h: h, ctx: r.Context()}
	defer cw.finish()
	if delegated[rp.Format] && !cache {
		h.delegate(cw, r, rp.Format, rp.Name, f.path, nil, 0)
		return
	}
	a, err := h.cached(r, rp, f.path, 0)
	if err != nil {
		cw.fail(err)
		return
	}
	format.ServeArtifact(cw, r, h.opts.Services, rp, a)
}

// cached finds a stored file, without fetching from any upstream: in a local repository, in a remote's cache, or in
// the members of a virtual repository the caller may read.
func (h *Handler) cached(r *http.Request, rp *repo.Repository, path string, depth int) (*artifact.Artifact, error) {
	notCached := fmt.Errorf("%w: not cached; fetch it through /%s/%s/ first", artifact.ErrNotFound, rp.Format, rp.Name)
	switch rp.Kind {
	case repo.Local:
		return h.opts.Services.Artifacts.Get(r.Context(), rp.ID, path)
	case repo.Remote:
		a, err := h.opts.Services.Artifacts.Get(r.Context(), rp.ID, path)
		if errors.Is(err, artifact.ErrNotFound) {
			return nil, notCached
		}
		return a, err
	}
	if depth < maxVirtualDepth {
		for _, name := range rp.Virtual.Members {
			member, err := h.get(r.Context(), name)
			if err != nil {
				continue
			}
			if h.opts.Auth.Authorize(r, member, path, auth.Read) != nil || format.Hidden(member.Format, path) {
				continue
			}
			a, err := h.cached(r, member, path, depth+1)
			if err == nil {
				return a, nil
			}
			if !errors.Is(err, artifact.ErrNotFound) {
				return nil, err
			}
		}
	}
	return nil, notCached
}

// deploy stores a file through the format's handler and answers Artifactory's deploy JSON.
func (h *Handler) deploy(w http.ResponseWriter, r *http.Request, principal *auth.Principal, f *fileRequest,
	rp *repo.Repository, cache bool) {
	switch {
	case cache:
		h.fail(w, errCacheWrite)
		return
	case !delegated[rp.Format]:
		h.fail(w, httpx.Public(fmt.Errorf("%w: %s packages are deployed with the format's client, to /%s/%s/",
			httpx.ErrMethod, rp.Format, rp.Format, rp.Name)))
		return
	case f.path == "" || f.folder:
		h.fail(w, errFolderPut)
		return
	}
	sums, err := checksumHeaders(r.Header)
	if err != nil {
		h.fail(w, err)
		return
	}
	r = r.Clone(r.Context())
	r.Header.Del(headerChecksum)
	for name, v := range map[string]string{headerSHA1: sums.SHA1, headerMD5: sums.MD5, headerSHA256: sums.SHA256} {
		if v != "" {
			r.Header.Set(name, v)
		}
	}
	body, size := io.Reader(r.Body), r.ContentLength
	if isTrue(r.Header.Get(headerDeploy)) {
		r.Header.Del(headerDeploy)
		if sums.SHA256 == "" {
			h.fail(w, errChecksumSHA256)
			return
		}
		a, err := h.readableByDigest(r, principal, "sha256:"+sums.SHA256)
		if err != nil {
			h.fail(w, err)
			return
		}
		// The stored content goes through the handler as if uploaded, so every check of a deploy applies; storing
		// it again references the same blob.
		rc, err := h.opts.Services.Blobs.Open(r.Context(), a.Digest, a.Size, 0, a.Size)
		if err != nil {
			h.fail(w, err)
			return
		}
		defer func() { _ = rc.Close() }()
		body, size = rc, a.Size
	}
	if f.props != nil {
		r = r.WithContext(artifact.WithDeployProperties(r.Context(), f.props))
	}
	cw := &capture{ResponseWriter: w, h: h, ctx: r.Context(), hold: true}
	h.delegate(cw, r, rp.Format, rp.Name, f.path, body, size)
	if cw.finish() {
		return
	}
	target, key := rp, f.key
	if rp.Kind == repo.Virtual {
		if target, err = h.get(r.Context(), rp.Virtual.DefaultDeploy); err != nil {
			h.fail(w, err)
			return
		}
		key = target.Name
	}
	res := deployResult{Repo: key, Path: "/" + f.path, CreatedBy: h.opts.Auth.Actor(r),
		Created: time.Now().UTC().Format(timeFormat), DownloadURI: h.fileURL("", key, f.path),
		URI: h.fileURL("api/storage/", key, f.path)}
	a, err := h.opts.Services.Artifacts.Get(r.Context(), target.ID, f.path)
	switch {
	case err == nil:
		c, err := h.checksums(r.Context(), a.Digest)
		if err != nil {
			h.fail(w, err)
			return
		}
		res.Created, res.MimeType, res.Size = a.CreatedAt.UTC().Format(timeFormat), a.ContentType, strconv.FormatInt(a.Size, 10)
		if a.UploadedBy != "" {
			res.CreatedBy = a.UploadedBy
		}
		res.Checksums, res.OriginalChecksums = &c, &c
	case !errors.Is(err, artifact.ErrNotFound):
		h.fail(w, err)
		return
	}
	// Otherwise the handler accepted a file it does not store (a Maven checksum or generated metadata).
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusCreated)
	_ = json.NewEncoder(w).Encode(res)
}

// timeFormat is how Artifactory writes times: ISO 8601 with milliseconds.
const timeFormat = "2006-01-02T15:04:05.000Z07:00"

// deployResult is the answer to a deploy, as Artifactory gives it.
type deployResult struct {
	Repo              string     `json:"repo"`
	Path              string     `json:"path"`
	Created           string     `json:"created"`
	CreatedBy         string     `json:"createdBy"`
	DownloadURI       string     `json:"downloadUri"`
	MimeType          string     `json:"mimeType,omitempty"`
	Size              string     `json:"size,omitempty"`
	Checksums         *checksums `json:"checksums,omitempty"`
	OriginalChecksums *checksums `json:"originalChecksums,omitempty"`
	URI               string     `json:"uri"`
}

// checksums are a file's digests, in hex. sha1 and md5 are empty for a blob stored before they were recorded and
// not yet backfilled.
type checksums struct {
	SHA1   string `json:"sha1,omitempty"`
	MD5    string `json:"md5,omitempty"`
	SHA256 string `json:"sha256"`
}

func (h *Handler) checksums(ctx context.Context, digest string) (checksums, error) {
	c, err := h.opts.Services.Blobs.Checksums(ctx, digest)
	if err != nil {
		return checksums{}, err
	}
	return checksums{SHA1: c.SHA1, MD5: c.MD5, SHA256: strings.TrimPrefix(digest, "sha256:")}, nil
}

// fileURL is the absolute URL of a file under the prefix, below api (e.g. "api/storage/") or not.
func (h *Handler) fileURL(api, key, path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return h.opts.PublicURL + Prefix + "/" + api + url.PathEscape(key) + "/" + strings.Join(segs, "/")
}

// checksumHeaders reads the checksums a deploy supplies: X-Checksum-Sha1, -Md5 and -Sha256, and X-Checksum, whose
// algorithm its length gives. Each must be hex of the right length; X-Checksum must agree with the specific header
// of its algorithm, if both are sent.
func checksumHeaders(hdr http.Header) (checksums, error) {
	var c checksums
	for _, s := range []struct {
		name string
		n    int
		dst  *string
	}{{headerSHA1, 40, &c.SHA1}, {headerMD5, 32, &c.MD5}, {headerSHA256, 64, &c.SHA256}} {
		v := strings.ToLower(strings.TrimSpace(hdr.Get(s.name)))
		if v != "" && !isHex(v, s.n) {
			return checksums{}, httpx.Public(fmt.Errorf("%w: %s must be %d hex characters", httpx.ErrBadRequest, s.name, s.n))
		}
		*s.dst = v
	}
	v := strings.ToLower(strings.TrimSpace(hdr.Get(headerChecksum)))
	if v == "" {
		return c, nil
	}
	var dst *string
	switch {
	case isHex(v, 64):
		dst = &c.SHA256
	case isHex(v, 40):
		dst = &c.SHA1
	case isHex(v, 32):
		dst = &c.MD5
	default:
		return checksums{}, httpx.Public(fmt.Errorf("%w: X-Checksum must be a SHA-256, SHA-1 or MD5 in hex",
			httpx.ErrBadRequest))
	}
	if *dst != "" && *dst != v {
		return checksums{}, httpx.Public(fmt.Errorf("%w: X-Checksum disagrees with the checksum header of its algorithm",
			httpx.ErrBadRequest))
	}
	*dst = v
	return c, nil
}

func isHex(s string, n int) bool {
	if len(s) != n {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// maxDigestCandidates bounds the files a checksum deploy looks at for one the caller may read.
const maxDigestCandidates = 1000

// readableByDigest finds a file, in any repository, whose content is digest and that the caller may read;
// errChecksumUnknown if there is none, the same whether the content is not stored or only in files the caller may
// not read. The answer is the same; the time it takes is not quite: checking files the caller may not read takes a
// lookup each. Telling them apart that way needs the SHA-256 of the content, and tells only that some file holds it.
func (h *Handler) readableByDigest(r *http.Request, principal *auth.Principal, digest string) (*artifact.Artifact, error) {
	var after int64
	for seen := 0; seen < maxDigestCandidates; {
		page, err := h.opts.Services.Artifacts.ByDigest(r.Context(), digest, after, 100)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			after = a.ID
			rp, err := h.opts.Repos.GetByID(r.Context(), a.RepositoryID)
			if errors.Is(err, repo.ErrNotFound) {
				continue
			}
			if err != nil {
				return nil, err
			}
			ok, err := h.allowed(r.Context(), principal, rp, a.Path, auth.Read)
			if err != nil {
				return nil, err
			}
			if ok && !format.Hidden(rp.Format, a.Path) {
				return a, nil
			}
		}
		if len(page) < 100 {
			break
		}
		seen += len(page)
	}
	return nil, errChecksumUnknown
}

// remove deletes a file through the format's handler, or the files under a folder, each through the handler.
func (h *Handler) remove(w http.ResponseWriter, r *http.Request, f *fileRequest, rp *repo.Repository, cache bool) {
	switch {
	case cache:
		h.fail(w, errCacheWrite)
		return
	case !delegated[rp.Format]:
		h.fail(w, httpx.Public(fmt.Errorf("%w: %s packages are deleted with the format's client or /api/v1",
			httpx.ErrMethod, rp.Format)))
		return
	case f.path == "":
		h.fail(w, errRootDelete)
		return
	}
	if rp.Kind != repo.Local {
		h.deleteOne(w, r, rp, f.path) // the handler answers: virtual and remote repositories take no deletes
		return
	}
	if !f.folder {
		_, err := h.opts.Services.Artifacts.Get(r.Context(), rp.ID, f.path)
		if err == nil {
			h.deleteOne(w, r, rp, f.path)
			return
		}
		if !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, err)
			return
		}
	}
	paths, err := h.folderFiles(r, rp, f.path)
	if err != nil {
		h.fail(w, err)
		return
	}
	// Every file first, so a folder holding one the caller may not delete is left whole.
	for _, p := range paths {
		if err := h.opts.Auth.Authorize(r, rp, p, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	for _, p := range paths {
		cw := &capture{ResponseWriter: w, h: h, ctx: r.Context(), hold: true}
		h.delegate(cw, r, rp.Format, rp.Name, p, nil, 0)
		if cw.finish() {
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteOne deletes one file through the handler and answers as it does, in Artifactory's error shape.
func (h *Handler) deleteOne(w http.ResponseWriter, r *http.Request, rp *repo.Repository, path string) {
	cw := &capture{ResponseWriter: w, h: h, ctx: r.Context(), hold: true}
	h.delegate(cw, r, rp.Format, rp.Name, path, nil, 0)
	if !cw.finish() {
		w.WriteHeader(http.StatusNoContent)
	}
}

// folderFiles lists the files under a folder that the caller may read, at most opts.FolderDeleteMax of them: a
// folder with more is refused whole (409), and one with none is not found.
func (h *Handler) folderFiles(r *http.Request, rp *repo.Repository, folder string) ([]string, error) {
	var paths []string
	after := ""
	for {
		page, err := h.opts.Services.Artifacts.List(r.Context(), rp.ID, folder+"/", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			after = a.Path
			if h.opts.Auth.Authorize(r, rp, a.Path, auth.Read) != nil || format.Hidden(rp.Format, a.Path) {
				continue
			}
			paths = append(paths, a.Path)
			if len(paths) > h.opts.FolderDeleteMax {
				return nil, httpx.Public(fmt.Errorf("%w: the folder holds more than %d files "+
					"(artifactory.folderDelete.maxFiles): delete a deeper path", httpx.ErrConflict, h.opts.FolderDeleteMax))
			}
		}
		if len(page) < 1000 {
			break
		}
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, folder)
	}
	return paths, nil
}

// delegate serves r through the handler of the format, as a request for /<name>/<path> (the handler's own path,
// without the /<format> prefix), with body as the request body if it is not nil.
func (h *Handler) delegate(w http.ResponseWriter, r *http.Request, formatName, name, path string, body io.Reader, size int64) {
	d := r.Clone(r.Context())
	d.URL = &url.URL{Path: "/" + name + "/" + path}
	d.RequestURI = d.URL.EscapedPath()
	if body != nil {
		d.Body, d.ContentLength = io.NopCloser(body), size
	}
	h.opts.Handlers[formatName].ServeHTTP(w, d)
}

// capture passes a handler's answer on in Artifactory's shape: an error ({"error": "..."}) is rewritten as
// {"errors":[...]}, with its status and message; a successful download gains X-Checksum-Sha1 and X-Checksum-Md5
// next to the handler's X-Checksum-Sha256. With hold set, a successful answer is not passed on at all: the caller
// writes its own.
type capture struct {
	http.ResponseWriter
	h      *Handler
	ctx    context.Context
	hold   bool
	status int
	errBuf *bytes.Buffer
}

func (c *capture) WriteHeader(status int) {
	if c.status != 0 {
		return
	}
	c.status = status
	if status >= 400 {
		c.errBuf = &bytes.Buffer{}
		return
	}
	if c.hold {
		return
	}
	hdr := c.Header()
	if sum := hdr.Get(headerSHA256); sum != "" && status < 300 {
		if sums, err := c.h.opts.Services.Blobs.Checksums(c.ctx, "sha256:"+sum); err == nil {
			if sums.SHA1 != "" {
				hdr.Set(headerSHA1, sums.SHA1)
			}
			if sums.MD5 != "" {
				hdr.Set(headerMD5, sums.MD5)
			}
		}
	}
	c.ResponseWriter.WriteHeader(status)
}

func (c *capture) Write(b []byte) (int, error) {
	if c.status == 0 {
		c.WriteHeader(http.StatusOK)
	}
	if c.errBuf != nil {
		return c.errBuf.Write(b)
	}
	if c.hold {
		return len(b), nil
	}
	return c.ResponseWriter.Write(b)
}

// fail answers err in Artifactory's shape, unless an answer was already started.
func (c *capture) fail(err error) {
	if c.status != 0 {
		return
	}
	c.status = httpx.Status(err)
	c.h.fail(c.ResponseWriter, err)
}

// finish writes a captured error, and reports whether the answer was an error (written) rather than a success.
func (c *capture) finish() bool {
	if c.errBuf == nil {
		return c.status >= 400
	}
	var e httpx.ErrorBody
	msg := http.StatusText(c.status)
	if json.Unmarshal(c.errBuf.Bytes(), &e) == nil && e.Error != "" {
		msg = e.Error
	}
	writeError(c.ResponseWriter, c.status, msg)
	c.errBuf = nil
	return true
}
