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

	"github.com/felixge/httpsnoop"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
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
// is a space). A value list (an unescaped ',') is a multi-valued property, refused in v1. A key given twice keeps its
// last value: jf rt upload --build-name in GitHub Actions repeats vcs.revision and vcs.url, the last as it means it.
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
	cw := h.newCapture(w, r.Context(), false)
	defer cw.finish()
	if delegated[rp.Format] && !cache {
		h.delegate(cw.out, r, rp.Format, rp.Name, f.path, nil, 0)
		return
	}
	a, err := h.cached(r, rp, f.path, 0)
	if err != nil {
		cw.fail(err)
		return
	}
	format.ServeArtifact(cw.out, r, h.opts.Services, rp, a)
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
	target, key, err := h.deployRepo(r, principal, rp, f.key, f.path)
	if err != nil {
		h.fail(w, err)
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
	cw := h.newCapture(w, r.Context(), true)
	h.delegate(cw.out, r, rp.Format, rp.Name, f.path, body, size)
	if cw.finish() {
		return
	}
	// The answer names the repository the file went to only if the caller may read it (checked above); otherwise
	// the key the caller gave.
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

// deployRepo returns the repository a deploy of path to rp (named key by the caller) stores into, and the key the
// answer names it by. A virtual repository deploys to its default deploy repository, which the format's handler would
// name in its errors (and the answer names): one the caller may not read is refused here instead, naming only the
// key the caller gave, like any deploy the caller may not make (401 to an anonymous caller).
func (h *Handler) deployRepo(r *http.Request, principal *auth.Principal, rp *repo.Repository, key, path string) (
	*repo.Repository, string, error) {
	if rp.Kind != repo.Virtual || rp.Virtual == nil || rp.Virtual.DefaultDeploy == "" {
		return rp, key, nil
	}
	readable, err := h.deployTarget(r, principal, rp.Virtual.DefaultDeploy, path)
	if err != nil {
		return nil, "", err
	}
	if readable == nil {
		if principal.Anonymous() {
			return nil, "", auth.ErrUnauthenticated
		}
		return nil, "", httpx.Public(fmt.Errorf("%w: deploy on %s", auth.ErrForbidden, key))
	}
	return readable, readable.Name, nil
}

// deployTarget returns the default deploy repository name of a virtual repository if the caller may read path in
// it, nil if not, or if it does not exist.
func (h *Handler) deployTarget(r *http.Request, principal *auth.Principal, name, path string) (*repo.Repository, error) {
	rp, err := h.get(r.Context(), name)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ok, err := h.allowed(r.Context(), principal, rp, path, auth.Read)
	if err != nil || !ok || format.Hidden(rp.Format, path) {
		return nil, err
	}
	return rp, nil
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
// Each segment of path is escaped on its own, into one buffer: a search answers with up to 10,000 of these.
func (h *Handler) fileURL(api, key, path string) string {
	var b strings.Builder
	k := url.PathEscape(key)
	b.Grow(len(h.opts.PublicURL) + len(Prefix) + len(api) + len(k) + len(path) + 2)
	b.WriteString(h.opts.PublicURL)
	b.WriteString(Prefix)
	b.WriteByte('/')
	b.WriteString(api)
	b.WriteString(k)
	b.WriteByte('/')
	for {
		seg, rest, more := strings.Cut(path, "/")
		b.WriteString(url.PathEscape(seg))
		if !more {
			return b.String()
		}
		b.WriteByte('/')
		path = rest
	}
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

// readableByDigest finds a file whose content is digest and that the caller may read; errChecksumUnknown if there
// is none, the same whether the content is not stored or only in files the caller may not read.
//
// It takes the same steps whatever is stored where the caller may not read: the repositories the caller may read
// (in full or in part) are found first, from the cached definitions and the caller's policy, and one query reads the
// content's files in those repositories only. Copies in other repositories never change the answer, and the index
// on content and repository (migration 22) lets the query skip them without reading them, so their number does not
// change the work either (see artifact.Store.ByDigest for when the planner may still read them). What remains is bounded and tells nothing new: in a repository the caller
// may read only in part (a grant limited to paths), a copy at a path outside the grant is read and checked (in
// memory) like any other; the caller may read that repository, and the copies there count towards
// maxDigestCandidates.
func (h *Handler) readableByDigest(r *http.Request, principal *auth.Principal, digest string) (*artifact.Artifact, error) {
	readable, ids, err := h.readableStores(r.Context(), principal)
	if err != nil {
		return nil, err
	}
	return h.firstReadable(r, principal, digest, readable, ids)
}

// readableStores returns the repositories that store files (not virtual ones) the caller may read, in full or in
// part, by id, and their ids.
func (h *Handler) readableStores(ctx context.Context, principal *auth.Principal) (map[int64]*repo.Repository, []int64, error) {
	all, err := h.list(ctx)
	if err != nil {
		return nil, nil, err
	}
	readable := map[int64]*repo.Repository{}
	ids := []int64{}
	for _, rp := range all {
		if rp.Kind == repo.Virtual {
			continue // stores nothing of its own
		}
		ok, err := h.allowed(ctx, principal, rp, "", auth.Read)
		if err != nil {
			return nil, nil, err
		}
		if ok {
			readable[rp.ID] = rp
			ids = append(ids, rp.ID)
		}
	}
	return readable, ids, nil
}

// firstReadable returns a file with the content digest that the caller may read, and that the vulnerability gate
// lets leave its repository, among the repositories of readableStores, or errChecksumUnknown. A file the gate blocks
// (or cannot check) is passed over as one the caller may not read: a checksum deploy must not store, where the gate
// may be laxer, content the caller could not download; the client then sends the content.
func (h *Handler) firstReadable(r *http.Request, principal *auth.Principal, digest string,
	readable map[int64]*repo.Repository, ids []int64) (*artifact.Artifact, error) {
	ctx := r.Context()
	files, err := h.byDigest(ctx, digest, ids, maxDigestCandidates)
	if err != nil {
		return nil, err
	}
	for _, a := range files {
		rp := readable[a.RepositoryID]
		if rp == nil {
			continue
		}
		ok, err := h.allowed(ctx, principal, rp, a.Path, auth.Read)
		if err != nil {
			return nil, err
		}
		if !ok || format.Hidden(rp.Format, a.Path) {
			continue
		}
		if blocked, _, err := h.gateBlocks(r, rp, a); err == nil && !blocked {
			return a, nil
		}
	}
	return nil, errChecksumUnknown
}

// gateBlocks reports whether the vulnerability gate keeps a's content in rp from leaving it, with the message a
// download would get, as format.ServeArtifact decides for a download (the decision is recorded the same way). A
// check that cannot be made is an error, which callers treat as blocked.
func (h *Handler) gateBlocks(r *http.Request, rp *repo.Repository, a *artifact.Artifact) (bool, string, error) {
	if h.opts.Services == nil || h.opts.Services.Gate == nil { // no gate (tests)
		return false, "", nil
	}
	g := h.opts.Services.Gate
	d, err := g.Check(r.Context(), rp, a)
	if err != nil {
		h.opts.Log.Error("vulnerability check failed; refusing to copy the content", "repository", rp.Name, "path", a.Path, "err", err)
		vuln.CheckFailed(rp)
		return true, "", err
	}
	msg, blocked := g.Verdict(r, rp, a.Path, a.Digest, d)
	return blocked, msg, nil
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
		cw := h.newCapture(w, r.Context(), true)
		h.delegate(cw.out, r, rp.Format, rp.Name, p, nil, 0)
		if cw.finish() {
			return
		}
	}
	w.WriteHeader(http.StatusNoContent)
}

// deleteOne deletes one file through the handler and answers as it does, in Artifactory's error shape.
func (h *Handler) deleteOne(w http.ResponseWriter, r *http.Request, rp *repo.Repository, path string) {
	cw := h.newCapture(w, r.Context(), true)
	h.delegate(cw.out, r, rp.Format, rp.Name, path, nil, 0)
	if !cw.finish() {
		w.WriteHeader(http.StatusNoContent)
	}
}

// folderFiles lists the files under a folder ("" for the whole repository) that the caller may read, for a folder
// delete or a change of properties under a folder. It reads at most opts.FolderDeleteMax files
// under the folder, whether the caller may read them or not, so a folder holding mostly files the caller may not
// read costs no more than one the caller may read whole: a folder with more is refused whole (409), and one with
// none the caller may read, among those read, is not found (it must not show that it exists by being too large). The refusal tells a caller who may read part of the folder that it holds
// more files than the limit, some perhaps hidden from them; nothing more.
func (h *Handler) folderFiles(r *http.Request, rp *repo.Repository, folder string) ([]string, error) {
	tooMany := httpx.Public(fmt.Errorf("%w: the folder holds more than %d files (artifactory.folderDelete.maxFiles): "+
		"use a deeper path", httpx.ErrConflict, h.opts.FolderDeleteMax))
	var paths []string
	after, scanned := "", 0
	for {
		// One more than the limit allows, at most: reading it is enough to refuse.
		limit := min(1000, h.opts.FolderDeleteMax+1-scanned)
		// In byte order: a range of the index on the folder's files only, however large the repository.
		page, err := h.opts.Services.Artifacts.ListByteOrder(r.Context(), rp.ID, prefixOf(folder), after, limit)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			after = a.Path
			if scanned++; scanned > h.opts.FolderDeleteMax {
				if len(paths) == 0 { // none the caller may read: not found, as a folder that does not exist
					return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, folder)
				}
				return nil, tooMany
			}
			if h.opts.Auth.Authorize(r, rp, a.Path, auth.Read) != nil || format.Hidden(rp.Format, a.Path) {
				continue
			}
			paths = append(paths, a.Path)
		}
		if len(page) < limit {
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
// next to the handler's X-Checksum-Sha256, a content type a browser cannot render as a page (format.SafeContentType)
// and the API's security headers. With hold set, a successful answer is not passed on at all: the caller writes its
// own. Handlers write to out, which intercepts only the status and the bodies of errors and held answers: a body
// passed on goes straight to the real writer, which keeps its io.ReaderFrom (sendfile) and http.Flusher.
type capture struct {
	w      http.ResponseWriter // the real writer
	out    http.ResponseWriter // what the handler writes to
	h      *Handler
	ctx    context.Context
	hold   bool
	status int
	errBuf *bytes.Buffer
}

// maxErrorBody bounds the error body of a handler kept to be rewritten.
const maxErrorBody = 64 << 10

func (h *Handler) newCapture(w http.ResponseWriter, ctx context.Context, hold bool) *capture {
	c := &capture{w: w, h: h, ctx: ctx, hold: hold}
	c.out = httpsnoop.Wrap(w, httpsnoop.Hooks{
		WriteHeader: func(next httpsnoop.WriteHeaderFunc) httpsnoop.WriteHeaderFunc {
			return func(status int) {
				if c.header(status) {
					next(status)
				}
			}
		},
		Write: func(next httpsnoop.WriteFunc) httpsnoop.WriteFunc {
			return func(b []byte) (int, error) {
				c.implicit()
				switch {
				case c.errBuf != nil:
					if c.errBuf.Len()+len(b) <= maxErrorBody {
						c.errBuf.Write(b)
					}
					return len(b), nil
				case c.hold:
					return len(b), nil
				}
				return next(b)
			}
		},
		ReadFrom: func(next httpsnoop.ReadFromFunc) httpsnoop.ReadFromFunc {
			return func(src io.Reader) (int64, error) {
				c.implicit()
				switch {
				case c.errBuf != nil:
					return io.Copy(c.errBuf, io.LimitReader(src, maxErrorBody))
				case c.hold:
					return io.Copy(io.Discard, src)
				}
				return next(src)
			}
		},
		Flush: func(next httpsnoop.FlushFunc) httpsnoop.FlushFunc {
			return func() {
				c.implicit()
				if c.errBuf == nil && !c.hold {
					next()
				}
			}
		},
	})
	return c
}

// implicit records the implicit 200 of a body written without a status.
func (c *capture) implicit() {
	if c.status == 0 {
		c.header(http.StatusOK)
	}
}

// header records the handler's status and reports whether it goes to the real writer: not for an error, whose body
// is kept to be rewritten, nor for a held answer. For a success, it adds the checksum headers, makes the content
// type safe and sets the security headers again (the handler may have set a weaker policy).
func (c *capture) header(status int) bool {
	if c.status != 0 {
		return false
	}
	c.status = status
	if status >= 400 {
		c.errBuf = &bytes.Buffer{}
		return false
	}
	if c.hold {
		return false
	}
	hdr := c.w.Header()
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
	if ct := hdr.Get("Content-Type"); ct != "" {
		if safe, inline := format.SafeContentType(ct); !inline {
			hdr.Set("Content-Type", safe)
			hdr.Set("Content-Disposition", "attachment")
		}
	}
	secure(hdr)
	return true
}

// fail answers err in Artifactory's shape, unless an answer was already started.
func (c *capture) fail(err error) {
	if c.status != 0 {
		return
	}
	c.status = httpx.Status(err)
	c.h.fail(c.w, err)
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
	writeError(c.w, c.status, msg)
	c.errBuf = nil
	return true
}
