// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"cmp"
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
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

// The storage API: api/storage/<key>/<path> (ADR 0020, rollout step 4).
//
//   - GET (and HEAD) with no query: file info, or folder info (a folder is a prefix of files the caller may read).
//   - GET ?list[&deep=1&depth=N&listFolders=1&mdTimestamps=1&includeRootPath=1]: a file listing.
//   - GET ?properties[=k1,k2]: a file's properties, each value as a one-element array.
//   - PUT ?properties=k=v;k2=v2[&recursive=0|1] and DELETE ?properties=k1,k2: set and delete properties, of a
//     file or of the files under a folder, one value per key.
//
// As for files, the repository and the path are checked first: what the caller may not read answers exactly like
// what does not exist (notFound), and a write the caller may not make answers 403 only then. A remote's cached files
// are under <remote>-cache; a virtual repository stores nothing of its own. Listings and folder info show only the
// files the caller may read and leave out the folders a format hides (format.Hidden): those are left out in the
// query itself, and a grant limited to some paths is checked file by file as the files are read, so nothing the
// caller may not read shows in an entry, a count, a time or the existence of a folder. Every listing is bounded
// (opts.ListingMax entries, maxListDepth levels) and runs in a read-only transaction with a statement timeout.

// maxListDepth is the deepest a deep listing goes below its folder: past it, the answer is 400.
const maxListDepth = 32

// listingTimeout bounds each statement of a listing or folder info.
const listingTimeout = 10 * time.Second

// defaultListingTimeout bounds a whole listing or folder info, every statement of it together, unless
// opts.ListingTimeout (artifactory.listing.timeout) says otherwise.
const defaultListingTimeout = 30 * time.Second

// listStatementRows is the most files files reads in one statement: the default artifactory.listing.maxEntries
// (100,000) and one more, so up to the default cap it takes one statement, and a larger cap (up to 1,000,000) is read
// in pages of this size, each statement with its own listingTimeout and all of them within the listing's
// opts.ListingTimeout. Only files pages: deep listings, and flat listings and folder info for a caller who may read
// only some paths. For a caller who may read the whole repository, a flat listing or folder info groups every file
// under the folder in one statement (Store.Children). Each page reads its own snapshot, so a file moved while a
// listing pages may be left out or listed under both its old and new path; no path is listed twice. A whole 1M-file
// repository, ten statements, lists in 3.1–3.7 s on the perf fixture with the response written
// (docs/performance.md): about 0.3 s a statement.
const listStatementRows = 100_001

// Bounds of a properties query string (ADR 0020, "Bodies and paths").
const (
	maxPropertyQuery = 64 << 10
	maxPropertyKeys  = 64
)

// Storage media types, as Artifactory names them.
const (
	mediaFileInfo   = "application/vnd.org.jfrog.artifactory.storage.FileInfo+json"
	mediaFolderInfo = "application/vnd.org.jfrog.artifactory.storage.FolderInfo+json"
	mediaFileList   = "application/vnd.org.jfrog.artifactory.storage.FileList+json"
	mediaProperties = "application/vnd.org.jfrog.artifactory.storage.ItemProperties+json"
)

// Errors of storage requests. Their messages depend only on the request and on what the caller may read.
var (
	errStorageParams = httpx.Public(fmt.Errorf("%w: matrix parameters (;key=value) are not accepted by the storage "+
		"API: give properties with ?properties= (a literal ';' in a name is %%3B)", httpx.ErrBadRequest))
	errStorageExclusive = httpx.Public(fmt.Errorf("%w: ?list and ?properties cannot be combined", httpx.ErrBadRequest))
	errStorageWrite     = httpx.Public(fmt.Errorf("%w: PUT and DELETE of api/storage take ?properties=",
		httpx.ErrBadRequest))
	errListAnonymous  = httpx.Public(fmt.Errorf("%w: a listing (?list) needs a signed-in caller", auth.ErrUnauthenticated))
	errStorageVirtual = httpx.Public(fmt.Errorf("%w: a virtual repository stores no files of its own: use the key of "+
		"a member repository", httpx.ErrBadRequest))
	errListFile         = httpx.Public(fmt.Errorf("%w: ?list takes a folder; for a file, ask without ?list", httpx.ErrBadRequest))
	errNoProperties     = httpx.Public(fmt.Errorf("%w: no properties found", httpx.ErrNotFound))
	errFolderProperties = httpx.Public(fmt.Errorf("%w: folders have no properties of their own: set them on the "+
		"files under the folder with recursive=1", httpx.ErrBadRequest))
	errTooExpensive = httpx.Public(fmt.Errorf("%w: query too expensive: list a deeper path", httpx.ErrBadRequest))
)

// storageRequest is a parsed api/storage request.
type storageRequest struct {
	*fileRequest
	// op is "" (info), "list" or "properties".
	op string
	// Listing options.
	deep, listFolders, mdTimestamps, includeRoot bool
	depth                                        int // 0: no limit given
	// keys are the property keys asked for (GET) or deleted (DELETE); set the properties set (PUT).
	keys []string
	set  map[string]string
	// recursive is false only for recursive=0.
	recursive bool
}

// flag parses a 0/1 listing option.
func flag(q url.Values, name string) (bool, error) {
	switch q.Get(name) {
	case "", "0", "false":
		return false, nil
	case "1", "true":
		return true, nil
	}
	return false, httpx.Public(fmt.Errorf("%w: %s must be 0 or 1", httpx.ErrBadRequest, name))
}

// parseStorage parses what only the request decides, before anything is looked up: the same request answers the
// same, whatever is stored.
func parseStorage(r *http.Request, rest string) (*storageRequest, error) {
	f, err := parseFile("/" + rest)
	if err != nil {
		return nil, err
	}
	if f == nil {
		return nil, errNotFound
	}
	if f.props != nil {
		return nil, errStorageParams
	}
	if len(r.URL.RawQuery) > maxPropertyQuery {
		return nil, httpx.Public(fmt.Errorf("%w: the query string is longer than %d bytes", httpx.ErrBadRequest,
			maxPropertyQuery))
	}
	q, err := parseQuery(r.URL.RawQuery)
	if err != nil {
		return nil, err
	}
	s := &storageRequest{fileRequest: f, recursive: true}
	for _, op := range []string{"lastModified", "stats", "permissions"} {
		if q.Has(op) {
			return nil, httpx.Public(fmt.Errorf("%w: ?%s is not supported (docs/artifactory.md)", httpx.ErrBadRequest, op))
		}
	}
	switch {
	case q.Has("list") && q.Has("properties"):
		return nil, errStorageExclusive
	case q.Has("list"):
		s.op = "list"
	case q.Has("properties"):
		s.op = "properties"
	}
	write := r.Method == http.MethodPut || r.Method == http.MethodDelete
	if write && s.op != "properties" {
		return nil, errStorageWrite
	}
	switch s.op {
	case "list":
		for name, dst := range map[string]*bool{"deep": &s.deep, "listFolders": &s.listFolders,
			"mdTimestamps": &s.mdTimestamps, "includeRootPath": &s.includeRoot} {
			if *dst, err = flag(q, name); err != nil {
				return nil, err
			}
		}
		if d := q.Get("depth"); d != "" {
			n, err := strconv.Atoi(d)
			if err != nil || n < 1 || n > maxListDepth {
				return nil, httpx.Public(fmt.Errorf("%w: depth must be 1 to %d", httpx.ErrBadRequest, maxListDepth))
			}
			s.depth = n
		}
	case "properties":
		v := q.Get("properties")
		switch r.Method {
		case http.MethodPut:
			if s.set, err = parsePropertySet(v); err != nil {
				return nil, err
			}
		default:
			if s.keys, err = parsePropertyKeys(v, r.Method == http.MethodDelete); err != nil {
				return nil, err
			}
		}
		if write {
			switch q.Get("recursive") {
			case "", "1":
			case "0":
				s.recursive = false
			default:
				return nil, httpx.Public(fmt.Errorf("%w: recursive must be 0 or 1", httpx.ErrBadRequest))
			}
		}
	}
	return s, nil
}

// parseQuery parses a query string as url.ParseQuery does, except that a ';' is part of a value, not refused: it
// separates the properties of ?properties=k=v;k2=v2.
func parseQuery(raw string) (url.Values, error) {
	q := url.Values{}
	for part := range strings.SplitSeq(raw, "&") {
		if part == "" {
			continue
		}
		k, v, _ := strings.Cut(part, "=")
		key, err1 := url.QueryUnescape(k)
		value, err2 := url.QueryUnescape(v)
		if err1 != nil || err2 != nil {
			return nil, httpx.Public(fmt.Errorf("%w: the query string is not validly percent-encoded", httpx.ErrBadRequest))
		}
		q[key] = append(q[key], value)
	}
	return q, nil
}

// splitEscaped splits s at each unescaped separator in seps; a backslash escapes the next character, as Artifactory
// documents for properties (",", "\", "|", "=" and ";" after a "\").
func splitEscaped(s string, seps string) []string {
	var out []string
	var cur strings.Builder
	for i := 0; i < len(s); i++ {
		switch c := s[i]; {
		case c == '\\' && i+1 < len(s):
			cur.WriteByte('\\')
			cur.WriteByte(s[i+1])
			i++
		case strings.IndexByte(seps, c) >= 0:
			out = append(out, cur.String())
			cur.Reset()
		default:
			cur.WriteByte(c)
		}
	}
	return append(out, cur.String())
}

// unescape removes the backslashes splitEscaped kept.
func unescape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '\\' && i+1 < len(s) {
			i++
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// parsePropertySet parses k=v;k2=v2 (";" or "|" between properties). A value list (an unescaped ",") or a key
// given twice is a multi-valued property, refused in v1 (errMultiValued).
func parsePropertySet(s string) (map[string]string, error) {
	props := map[string]string{}
	for _, pair := range splitEscaped(s, ";|") {
		if pair == "" {
			continue
		}
		kv := splitEscaped(pair, "=")
		if len(kv) < 2 {
			return nil, httpx.Public(fmt.Errorf("%w: properties: %q is not key=value", httpx.ErrBadRequest, unescape(pair)))
		}
		k := unescape(kv[0])
		v := strings.Join(kv[1:], "=")
		if len(splitEscaped(v, ",")) > 1 {
			return nil, errMultiValued
		}
		if _, dup := props[k]; dup {
			return nil, errMultiValued
		}
		props[k] = unescape(v)
	}
	if len(props) == 0 {
		return nil, httpx.Public(fmt.Errorf("%w: properties: give key=value", httpx.ErrBadRequest))
	}
	if len(props) > maxPropertyKeys {
		return nil, httpx.Public(fmt.Errorf("%w: at most %d properties", httpx.ErrBadRequest, maxPropertyKeys))
	}
	if err := artifact.ValidateProperties(props); err != nil {
		return nil, httpx.Public(fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // message only
	}
	return props, nil
}

// parsePropertyKeys parses k1,k2: the keys GET returns (all for none) or DELETE removes (at least one).
func parsePropertyKeys(s string, required bool) ([]string, error) {
	var keys []string
	for _, k := range splitEscaped(s, ",") {
		if k = unescape(k); k == "" {
			continue
		}
		if err := artifact.ValidatePropertyKey(k); err != nil {
			return nil, httpx.Public(fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // message only
		}
		if !slices.Contains(keys, k) {
			keys = append(keys, k)
		}
	}
	if required && len(keys) == 0 {
		return nil, httpx.Public(fmt.Errorf("%w: properties: give the keys to delete", httpx.ErrBadRequest))
	}
	if len(keys) > maxPropertyKeys {
		return nil, httpx.Public(fmt.Errorf("%w: at most %d properties", httpx.ErrBadRequest, maxPropertyKeys))
	}
	return keys, nil
}

// storage serves api/storage/<key>/<path>.
func (h *Handler) storage(w http.ResponseWriter, r *http.Request, rest string) {
	s, err := parseStorage(r, rest)
	if err != nil {
		h.fail(w, err)
		return
	}
	p, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	if s.op == "list" && p.Anonymous() {
		h.fail(w, errListAnonymous) // as Artifactory: listings need a signed-in caller, whatever the key
		return
	}
	rp, err := h.readableAt(r, p, s.key, "")
	if err != nil {
		h.fail(w, err)
		return
	}
	if rp == nil {
		h.notFound(w, p)
		return
	}
	cache := h.cacheKey(s.key, rp)
	switch {
	case rp.Kind == repo.Virtual:
		h.fail(w, errStorageVirtual)
		return
	case rp.Kind == repo.Remote && !cache:
		h.fail(w, httpx.Public(fmt.Errorf("%w: the files remote repository %s has cached are under %s%s",
			httpx.ErrBadRequest, s.key, rp.Name, cacheSuffix)))
		return
	}
	r = r.WithContext(audit.WithAPI(r.Context(), API))
	switch {
	case r.Method == http.MethodPut || r.Method == http.MethodDelete:
		h.changeProperties(w, r, p, s, rp)
	case s.op == "list":
		h.listing(w, r, p, s, rp)
	case s.op == "properties":
		h.itemProperties(w, r, p, s, rp)
	default:
		h.info(w, r, p, s, rp)
	}
}

// visible reports whether the caller may read the file at path: its grants allow it and its format does not hide
// it.
func (h *Handler) visible(ctx context.Context, p *auth.Principal, rp *repo.Repository, path string) (bool, error) {
	if format.Hidden(rp.Format, path) {
		return false, nil
	}
	return h.allowed(ctx, p, rp, path, auth.Read)
}

// readableFile returns the file at path if the caller may read it, nil otherwise: the same one query whether the
// file is missing or hidden.
func (h *Handler) readableFile(ctx context.Context, p *auth.Principal, rp *repo.Repository, s *storageRequest) (*artifact.Artifact, error) {
	if s.path == "" || s.folder {
		return nil, nil
	}
	a, err := h.opts.Services.Artifacts.Get(ctx, rp.ID, s.path)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	ok, err := h.visible(ctx, p, rp, s.path)
	if err != nil || !ok {
		return nil, err
	}
	return a, nil
}

// storageURL is the api/storage URL of path ("" for the repository) under key.
func (h *Handler) storageURL(key, path string) string {
	if path == "" {
		return h.opts.PublicURL + Prefix + "/api/storage/" + url.PathEscape(key)
	}
	return h.fileURL("api/storage/", key, path)
}

func stamp(t time.Time) string { return t.UTC().Format(timeFormat) }

// fileInfo is a file's information, as Artifactory gives it.
type fileInfo struct {
	URI               string    `json:"uri"`
	DownloadURI       string    `json:"downloadUri"`
	Repo              string    `json:"repo"`
	Path              string    `json:"path"`
	Created           string    `json:"created"`
	CreatedBy         string    `json:"createdBy,omitempty"`
	LastModified      string    `json:"lastModified"`
	ModifiedBy        string    `json:"modifiedBy,omitempty"`
	LastUpdated       string    `json:"lastUpdated"`
	Size              string    `json:"size"`
	MimeType          string    `json:"mimeType"`
	Checksums         checksums `json:"checksums"`
	OriginalChecksums checksums `json:"originalChecksums"`
}

// folderInfo is a folder's information, as Artifactory gives it.
type folderInfo struct {
	URI          string        `json:"uri"`
	Repo         string        `json:"repo"`
	Path         string        `json:"path"`
	Created      string        `json:"created"`
	LastModified string        `json:"lastModified"`
	LastUpdated  string        `json:"lastUpdated"`
	Children     []folderChild `json:"children"`
}

type folderChild struct {
	URI    string `json:"uri"`
	Folder bool   `json:"folder"`
}

// fileInfoOf builds a file's information under the key the caller used.
func (h *Handler) fileInfoOf(ctx context.Context, key string, a *artifact.Artifact) (fileInfo, error) {
	c, err := h.checksums(ctx, a.Digest)
	if err != nil {
		return fileInfo{}, err
	}
	return fileInfo{URI: h.storageURL(key, a.Path), DownloadURI: h.fileURL("", key, a.Path), Repo: key,
		Path: "/" + a.Path, Created: stamp(a.CreatedAt), CreatedBy: a.UploadedBy, LastModified: stamp(a.UpdatedAt),
		ModifiedBy: a.UploadedBy, LastUpdated: stamp(a.UpdatedAt), Size: strconv.FormatInt(a.Size, 10),
		MimeType: a.ContentType, Checksums: c, OriginalChecksums: c}, nil
}

// writeStorage answers 200 with v as JSON of the media type.
func writeStorage(w http.ResponseWriter, media string, v any) {
	w.Header().Set("Content-Type", media)
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = jsonEncode(w, v)
}

// prefixOf is the prefix of the files under the folder at path ("" for the repository's root).
func prefixOf(path string) string {
	if path == "" {
		return ""
	}
	return path + "/"
}

// info answers file info, or folder info.
func (h *Handler) info(w http.ResponseWriter, r *http.Request, p *auth.Principal, s *storageRequest, rp *repo.Repository) {
	ctx := r.Context()
	a, err := h.readableFile(ctx, p, rp, s)
	if err != nil {
		h.fail(w, err)
		return
	}
	if a != nil {
		fi, err := h.fileInfoOf(ctx, s.key, a)
		if err != nil {
			h.fail(w, err)
			return
		}
		writeStorage(w, mediaFileInfo, fi)
		return
	}
	var children []artifact.ChildEntry
	err = h.readListing(ctx, h.opts.Services.Artifacts, func(ctx context.Context, st *artifact.Store) error {
		var err error
		children, err = h.children(ctx, st, p, rp, prefixOf(s.path), false)
		return err
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(children) == 0 && s.path != "" {
		h.notFound(w, p)
		return
	}
	created, modified := folderTimes(rp, s.path, children)
	fi := folderInfo{URI: h.storageURL(s.key, s.path), Repo: s.key, Path: "/" + s.path, Created: created,
		LastModified: modified, LastUpdated: modified, Children: []folderChild{}}
	for _, c := range children {
		fi.Children = append(fi.Children, folderChild{URI: "/" + c.Name, Folder: c.Folder})
	}
	writeStorage(w, mediaFolderInfo, fi)
}

// folderTimes are a folder's created and last modified times: those of the oldest and newest file under it, and
// the repository's for an empty repository.
func folderTimes(rp *repo.Repository, path string, children []artifact.ChildEntry) (string, string) {
	if len(children) == 0 {
		return stamp(rp.CreatedAt), stamp(rp.UpdatedAt)
	}
	created, modified := children[0].CreatedAt, children[0].UpdatedAt
	for _, c := range children[1:] {
		if c.CreatedAt.Before(created) {
			created = c.CreatedAt
		}
		if c.UpdatedAt.After(modified) {
			modified = c.UpdatedAt
		}
	}
	return stamp(created), stamp(modified)
}

// readListing runs fn, a listing or folder info, in a read-only transaction on st: each statement bounded by
// listingTimeout, and all of them together by opts.ListingTimeout, which fn's context carries. Past either the
// answer is errTooExpensive.
func (h *Handler) readListing(ctx context.Context, st *artifact.Store, fn func(context.Context, *artifact.Store) error) error {
	lctx, cancel := context.WithTimeout(ctx, cmp.Or(h.opts.ListingTimeout, defaultListingTimeout))
	defer cancel()
	err := st.ReadOnly(lctx, listingTimeout, func(st *artifact.Store) error { return fn(lctx, st) })
	if err != nil && ctx.Err() == nil && errors.Is(lctx.Err(), context.DeadlineExceeded) {
		return errTooExpensive
	}
	return listingError(err)
}

// listingError maps a statement timeout to its 400.
func listingError(err error) error {
	if errors.Is(err, artifact.ErrTooExpensive) {
		return errTooExpensive
	}
	return err
}

// tooMany refuses a listing past opts.ListingMax.
func (h *Handler) tooMany() error {
	return httpx.Public(fmt.Errorf("%w: the folder holds more than %d entries (artifactory.listing.maxEntries): list "+
		"a deeper path", httpx.ErrBadRequest, h.opts.ListingMax))
}

// children lists the entries directly under prefix that the caller may read, at most opts.ListingMax (more is
// tooMany). A caller who may read the whole repository gets them from one grouping query; one whose grants are
// limited to some paths gets them from the files under prefix, read and checked one by one: at most ListingMax+1
// files are read, whether the caller may read them or not, so the work and the refusal are bounded alike.
// Without detail a file's checksums and properties are left out (artifact.Store.Children), as folder info shows only
// names.
func (h *Handler) children(ctx context.Context, st *artifact.Store, p *auth.Principal, rp *repo.Repository,
	prefix string, detail bool) ([]artifact.ChildEntry, error) {
	hidden := format.HiddenFolders(rp.Format)
	everywhere, err := h.everywhere(ctx, p, rp)
	if err != nil {
		return nil, err
	}
	if everywhere {
		out, err := st.Children(ctx, rp.ID, prefix, hidden, h.opts.ListingMax+1, detail)
		if err != nil {
			return nil, err
		}
		if len(out) > h.opts.ListingMax {
			return nil, h.tooMany()
		}
		return out, nil
	}
	files, err := h.files(ctx, st, p, rp, prefix, detail)
	if err != nil {
		return nil, err
	}
	type key struct {
		name   string
		folder bool
	}
	byKey := map[key]*artifact.ChildEntry{}
	var order []key
	for _, f := range files {
		name, _, folder := strings.Cut(f.Path[len(prefix):], "/")
		k := key{name, folder}
		c := byKey[k]
		if c == nil {
			c = &artifact.ChildEntry{Name: name, Folder: folder, CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt}
			byKey[k] = c
			order = append(order, k)
		}
		if f.CreatedAt.Before(c.CreatedAt) {
			c.CreatedAt = f.CreatedAt
		}
		if f.UpdatedAt.After(c.UpdatedAt) {
			c.UpdatedAt = f.UpdatedAt
		}
		if !folder {
			c.Size, c.SHA1, c.SHA256, c.HasProperties = f.Size, f.SHA1, f.SHA256, f.HasProperties
		}
	}
	if len(order) > h.opts.ListingMax {
		return nil, h.tooMany()
	}
	slices.SortFunc(order, func(a, b key) int {
		if a.name != b.name {
			return strings.Compare(a.name, b.name)
		}
		if a.folder == b.folder {
			return 0
		}
		if a.folder {
			return 1
		}
		return -1
	})
	out := make([]artifact.ChildEntry, 0, len(order))
	for _, k := range order {
		out = append(out, *byKey[k])
	}
	return out, nil
}

// everywhere reports whether the caller may read every path of rp, so a listing needs no per-path check.
func (h *Handler) everywhere(ctx context.Context, p *auth.Principal, rp *repo.Repository) (bool, error) {
	if h.allowedEverywhere != nil {
		return h.allowedEverywhere(ctx, p, rp, auth.Read)
	}
	return false, nil
}

// files reads the files under prefix that the caller may read, in byte order of their paths. It reads at most
// opts.ListingMax+1 files, whether the caller may read them or not: more is tooMany, unless the caller may read none
// of those read, when the answer is no files, as for a folder that does not exist (a folder holding only files
// hidden from the caller must not show that it exists by being too large to list). The root of a repository the
// caller may read always exists, so there it stays tooMany.
func (h *Handler) files(ctx context.Context, st *artifact.Store, p *auth.Principal, rp *repo.Repository,
	prefix string, props bool) ([]artifact.FileEntry, error) {
	hidden := format.HiddenFolders(rp.Format)
	everywhere, err := h.everywhere(ctx, p, rp)
	if err != nil {
		return nil, err
	}
	var out []artifact.FileEntry
	after, scanned := "", 0
	for {
		// Up to the default cap in one statement: the files read are bounded by ListingMax+1 in any case, and those
		// kept are held until the answer, so smaller pages would only add statements. A larger cap pages, so that no
		// statement reads more than listStatementRows under its listingTimeout.
		limit := min(h.listRows, h.opts.ListingMax+1-scanned)
		page, err := st.Files(ctx, rp.ID, prefix, hidden, after, limit, props)
		if err != nil {
			return nil, err
		}
		for _, f := range page {
			after = f.Path
			if scanned++; scanned > h.opts.ListingMax {
				if len(out) == 0 && prefix != "" {
					return nil, nil
				}
				return nil, h.tooMany()
			}
			if !everywhere {
				ok, err := h.visible(ctx, p, rp, f.Path)
				if err != nil {
					return nil, err
				}
				if !ok {
					continue
				}
			}
			out = append(out, f)
		}
		if len(page) < limit {
			return out, nil
		}
	}
}

// fileList is a listing, as Artifactory gives it.
type fileList struct {
	URI     string      `json:"uri"`
	Created string      `json:"created"`
	Files   []listEntry `json:"files"`
}

// listEntry is one file or folder of a listing. Unlike file info, its size is a number (-1 for a folder), and a
// file has its sha2 (SHA-256) as well as its sha1 once known.
type listEntry struct {
	URI          string            `json:"uri"`
	Size         int64             `json:"size"`
	LastModified string            `json:"lastModified"`
	Folder       bool              `json:"folder"`
	SHA1         string            `json:"sha1,omitempty"`
	SHA2         string            `json:"sha2,omitempty"`
	MdTimestamps map[string]string `json:"mdTimestamps,omitempty"`
}

// listing answers ?list: the files (and, with listFolders, the folders) directly under the folder, or with deep
// every one below it, to depth levels. Files show their sha1 once known, and with mdTimestamps when their
// properties last changed (the file's last update).
func (h *Handler) listing(w http.ResponseWriter, r *http.Request, p *auth.Principal, s *storageRequest, rp *repo.Repository) {
	ctx := r.Context()
	a, err := h.readableFile(ctx, p, rp, s)
	if err != nil {
		h.fail(w, err)
		return
	}
	if a != nil {
		h.fail(w, errListFile)
		return
	}
	prefix := prefixOf(s.path)
	var entries []listEntry
	var children []artifact.ChildEntry
	found := false
	err = h.readListing(ctx, h.opts.Services.Artifacts, func(ctx context.Context, st *artifact.Store) error {
		var err error
		if !s.deep {
			children, err = h.children(ctx, st, p, rp, prefix, true)
			found = len(children) > 0
			return err
		}
		files, err := h.files(ctx, st, p, rp, prefix, s.mdTimestamps)
		if err != nil {
			return err
		}
		found = len(files) > 0
		entries, children, err = h.deepEntries(s, prefix, files)
		return err
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	if !found && s.path != "" {
		h.notFound(w, p)
		return
	}
	created, modified := folderTimes(rp, s.path, children)
	out := fileList{URI: h.storageURL(s.key, s.path), Created: created, Files: []listEntry{}}
	if s.includeRoot {
		out.Files = append(out.Files, listEntry{URI: "/", Size: -1, LastModified: modified, Folder: true})
	}
	if !s.deep {
		for _, c := range children {
			if c.Folder && !s.listFolders {
				continue
			}
			entries = append(entries, h.entry(s, "/"+c.Name, c))
		}
	}
	if len(out.Files)+len(entries) > h.opts.ListingMax {
		h.fail(w, h.tooMany())
		return
	}
	out.Files = append(out.Files, entries...)
	writeStorage(w, mediaFileList, out)
}

// entry is one listing entry for c at uri.
func (h *Handler) entry(s *storageRequest, uri string, c artifact.ChildEntry) listEntry {
	e := listEntry{URI: uri, Size: -1, LastModified: stamp(c.UpdatedAt), Folder: c.Folder}
	if !c.Folder {
		e.Size, e.SHA1, e.SHA2 = c.Size, c.SHA1, c.SHA256
		if s.mdTimestamps && c.HasProperties {
			e.MdTimestamps = map[string]string{"properties": stamp(c.UpdatedAt)}
		}
	}
	return e
}

// deepEntries builds a deep listing from the files under prefix the caller may read: the files at most s.depth
// levels below it, and with listFolders the folders on their way. children summarises the files directly and
// further below, for the folder's own times. A file deeper than maxListDepth with no depth given refuses the
// listing.
func (h *Handler) deepEntries(s *storageRequest, prefix string, files []artifact.FileEntry) ([]listEntry, []artifact.ChildEntry, error) {
	depth := s.depth
	if depth == 0 {
		depth = maxListDepth
	}
	folders := map[string]*artifact.ChildEntry{}
	entries := make([]listEntry, 0, len(files))
	all := make([]artifact.ChildEntry, 0, len(files))
	for _, f := range files {
		rel := f.Path[len(prefix):]
		segs := strings.Split(rel, "/")
		if len(segs) > maxListDepth && s.depth == 0 {
			return nil, nil, httpx.Public(fmt.Errorf("%w: files lie more than %d levels below the folder: give depth, "+
				"or list a deeper path", httpx.ErrBadRequest, maxListDepth))
		}
		c := artifact.ChildEntry{Name: rel, CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt, Size: f.Size, SHA1: f.SHA1,
			SHA256: f.SHA256, HasProperties: f.HasProperties}
		all = append(all, c)
		if s.listFolders {
			for i := 1; i < len(segs) && i <= depth; i++ {
				name := strings.Join(segs[:i], "/")
				d := folders[name]
				if d == nil {
					d = &artifact.ChildEntry{Name: name, Folder: true, CreatedAt: f.CreatedAt, UpdatedAt: f.UpdatedAt}
					folders[name] = d
					entries = append(entries, listEntry{URI: "/" + name, Folder: true}) // filled below
				}
				if f.UpdatedAt.After(d.UpdatedAt) {
					d.UpdatedAt = f.UpdatedAt
				}
			}
		}
		if len(segs) <= depth {
			entries = append(entries, h.entry(s, "/"+rel, c))
		}
		if len(entries) > h.opts.ListingMax {
			return nil, nil, h.tooMany()
		}
	}
	for i, e := range entries {
		if e.Folder {
			entries[i] = h.entry(s, e.URI, *folders[strings.TrimPrefix(e.URI, "/")])
		}
	}
	return entries, all, nil
}

// itemProperties answers GET ?properties[=k1,k2]: the properties of a file the caller may read, each value as a
// one-element array; 404 when it has none of those asked for (folders have none).
func (h *Handler) itemProperties(w http.ResponseWriter, r *http.Request, p *auth.Principal, s *storageRequest, rp *repo.Repository) {
	ctx := r.Context()
	a, err := h.readableFile(ctx, p, rp, s)
	if err != nil {
		h.fail(w, err)
		return
	}
	if a == nil {
		h.notFound(w, p)
		return
	}
	props, err := h.opts.Services.Artifacts.Properties(ctx, a.ID)
	if err != nil {
		h.fail(w, err)
		return
	}
	out := struct {
		URI        string              `json:"uri"`
		Properties map[string][]string `json:"properties"`
	}{URI: h.storageURL(s.key, a.Path), Properties: map[string][]string{}}
	for k, v := range props {
		if len(s.keys) == 0 || slices.Contains(s.keys, k) {
			out.Properties[k] = []string{v}
		}
	}
	if len(out.Properties) == 0 {
		h.fail(w, errNoProperties)
		return
	}
	writeStorage(w, mediaProperties, out)
}

// changeProperties answers PUT and DELETE ?properties: on a file the caller may read, or with recursive (the
// default) on every file under a folder that it may read, bounded like a folder delete. The caller needs annotate on
// every one of them, checked before any changes; each change goes through the store as /api/v1 does, and is
// audited as artifact.properties.
func (h *Handler) changeProperties(w http.ResponseWriter, r *http.Request, p *auth.Principal, s *storageRequest, rp *repo.Repository) {
	ctx := r.Context()
	a, err := h.readableFile(ctx, p, rp, s)
	if err != nil {
		h.fail(w, err)
		return
	}
	var paths []string
	if a != nil {
		paths = []string{a.Path}
	} else {
		paths, err = h.folderFiles(r, rp, s.path)
		if errors.Is(err, artifact.ErrNotFound) {
			h.notFound(w, p)
			return
		}
		if err != nil {
			h.fail(w, err)
			return
		}
		if !s.recursive {
			h.fail(w, errFolderProperties)
			return
		}
	}
	for _, path := range paths {
		if err := h.opts.Auth.Authorize(r, rp, path, auth.Annotate); err != nil {
			h.fail(w, err)
			return
		}
	}
	for _, path := range paths {
		var change artifact.PropertyChange
		if r.Method == http.MethodPut {
			change, err = h.opts.Services.Artifacts.MergeProperties(ctx, rp.ID, path, s.set, nil)
		} else {
			change, err = h.opts.Services.Artifacts.MergeProperties(ctx, rp.ID, path, nil, s.keys)
		}
		if err != nil {
			h.fail(w, err)
			return
		}
		if !change.Empty() {
			h.opts.Auth.Audit(r, "artifact.properties", rp.Name+"/"+path, true,
				map[string]any{"set": change.Set, "removed": change.Removed})
		}
	}
	w.WriteHeader(http.StatusNoContent)
}
