// SPDX-License-Identifier: Apache-2.0

package artifactory

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Copy and move: POST api/copy/<key>/<path>?to=/<key>/<path> and api/move/... (ADR 0020, "Later"), as jf rt copy and
// jf rt move send them, one file each, and as scripts send them for a folder.
//
// A copy is a deploy of the stored content through the target format's handler, as a checksum deploy is: every
// check of a deploy applies (deploy permission, version policy, overwrite rules, size limits, quotas, hooks and
// audit), and the content is still stored once. A move is that copy, then a delete of the source through its
// format's handler, so legal holds and release and build pins keep a file where it is (the copy stays, and the
// answer says the source was not deleted). The properties of a file go with it.
//
// The source must be readable, and a hidden source or target answers like a missing one. A file the vulnerability
// gate blocks in the source repository is not copied or moved: its content would leave the repository that blocks
// it, as a download would. Before anything is written, every file is checked for deploy on the target and, for a
// move, delete on the source, so a request the caller lacks a permission for changes nothing. The other checks of a
// deploy (overwrite rules, version policy, size, quota, the gate) are made file by file as each is copied: one that
// fails leaves the files copied before it in place, and the answer names it. A folder is its files, at most
// artifactory.folderDelete.maxFiles of them, as for a folder delete.

// errNoKey answers a copy or move whose source or target names no repository.
var errNoKey = httpx.Public(fmt.Errorf("%w: name a repository: /<repository>/<path>", httpx.ErrBadRequest))

// errCopyFormat answers a copy or move whose source or target is not a generic or maven repository.
var errCopyFormat = httpx.Public(fmt.Errorf("%w: copy and move are supported between generic and maven "+
	"repositories only: use the format's client for other packages", httpx.ErrMethod))

// copyParams are the query parameters of a copy or move.
var copyParams = []string{"to", "dry", "suppressLayouts", "failFast"}

// copyOptions are a copy or move request's parameters.
type copyOptions struct {
	to       *fileRequest
	dry      bool
	failFast bool
}

func badCopy(format string, args ...any) error {
	return httpx.Public(fmt.Errorf("%w: %s", httpx.ErrBadRequest, fmt.Sprintf(format, args...)))
}

// parseCopyQuery reads a copy or move request's query. suppressLayouts is accepted and changes nothing: Stashyard
// has no layouts, so paths are never translated between repositories.
func parseCopyQuery(q url.Values) (*copyOptions, error) {
	o := &copyOptions{}
	for k, v := range q {
		if !slices.Contains(copyParams, k) {
			return nil, badCopy("%s is not supported here", k)
		}
		if len(v) != 1 {
			return nil, badCopy("%s is given more than once", k)
		}
	}
	for _, b := range []struct {
		name string
		dst  *bool
	}{{"dry", &o.dry}, {"failFast", &o.failFast}, {"suppressLayouts", new(bool)}} {
		if v := q.Get(b.name); v != "" {
			var err error
			if *b.dst, err = strconv.ParseBool(v); err != nil {
				return nil, badCopy("%s must be 0 or 1", b.name)
			}
		}
	}
	to := strings.TrimPrefix(q.Get("to"), "/")
	if to == "" {
		return nil, badCopy("to must name the target: to=/<repository>/<path>")
	}
	// The value is decoded: each segment is escaped again for parseFile, so a ';' is a name's and not a parameter.
	segs := strings.Split(to, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	f, err := parseFile("/" + strings.Join(segs, "/"))
	if err != nil {
		return nil, err
	}
	if f == nil { // to=//x: no repository
		return nil, errNoKey
	}
	o.to = f
	return o, nil
}

// copyPair is one file to copy: its path in the source and in the target.
type copyPair struct{ src, dst string }

// copyPairs maps the source files onto the target. A file goes to the target path, or under it with its name when
// the target ends with '/' or is a repository's root; a folder's files keep their paths below it, under the target
// path, or under <target>/<folder name> when the target ends with '/'.
func copyPairs(src *fileRequest, files []string, folder bool, to *fileRequest) ([]copyPair, error) {
	into := to.folder || to.path == ""
	base := to.path
	if folder {
		if into && src.path != "" {
			base = joinPath(to.path, path.Base(src.path))
		}
	} else if into {
		base = joinPath(to.path, path.Base(src.path))
	}
	pairs := make([]copyPair, 0, len(files))
	for _, f := range files {
		dst := base
		if folder {
			dst = joinPath(base, strings.TrimPrefix(f, prefixOf(src.path)))
		}
		if err := artifact.ValidatePath(dst); err != nil {
			return nil, err
		}
		pairs = append(pairs, copyPair{src: f, dst: dst})
	}
	return pairs, nil
}

func joinPath(a, b string) string {
	if a == "" {
		return b
	}
	return a + "/" + b
}

// moveResult is the answer to a copy or move, as Artifactory gives it.
type moveResult struct {
	Messages []moveMessage `json:"messages"`
}

type moveMessage struct {
	Level   string `json:"level"`
	Message string `json:"message"`
}

func (h *Handler) copyFiles(w http.ResponseWriter, r *http.Request, rest string) {
	h.copyOrMove(w, r, rest, false)
}

func (h *Handler) moveFiles(w http.ResponseWriter, r *http.Request, rest string) {
	h.copyOrMove(w, r, rest, true)
}

// maxCopyErrors bounds the errors one answer lists.
const maxCopyErrors = 100

// copyOrMove serves POST api/copy/... and api/move/...; rest is the escaped source path.
func (h *Handler) copyOrMove(w http.ResponseWriter, r *http.Request, rest string, move bool) {
	verb := map[bool]string{false: "copy", true: "move"}[move]
	// What only the request decides comes first: it answers the same whatever is stored.
	src, err := parseFile("/" + rest)
	switch {
	case err != nil:
	case src == nil: // api/copy//x: no repository
		err = errNoKey
	case src.props != nil:
		err = errParamsMethod
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	o, err := parseCopyQuery(r.URL.Query())
	if err == nil && move && src.path == "" {
		err = badCopy("moving all of a repository is not supported here: move a folder inside it")
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	principal, err := h.opts.Auth.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	srcRp, err := h.readableAt(r, principal, src.key, src.path)
	if err == nil && srcRp == nil {
		h.notFound(w, principal)
		return
	}
	dstRp, err := h.copyTarget(r, principal, err, o.to)
	if err == nil && dstRp == nil {
		h.notFound(w, principal)
		return
	}
	switch {
	case err != nil:
	case !delegated[srcRp.Format] || !delegated[dstRp.Format]:
		err = errCopyFormat
	case srcRp.Kind == repo.Virtual:
		err = badCopy("%s from a repository that stores files: a local one, or <remote>-cache", verb)
	case move && srcRp.Kind != repo.Local:
		err = errCacheWrite
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	target, _, err := h.deployRepo(r, principal, dstRp, o.to.key, o.to.path)
	if err != nil {
		h.fail(w, err)
		return
	}
	files, folder, err := h.copySources(r, srcRp, src)
	var pairs []copyPair
	if err == nil {
		pairs, err = copyPairs(src, files, folder, o.to)
	}
	for _, p := range pairs {
		if err != nil {
			break
		}
		switch {
		case target.ID == srcRp.ID && p.dst == p.src:
			err = badCopy("the source and the target are the same: %s", p.src)
		case target.ID == srcRp.ID && folder && strings.HasPrefix(p.dst, prefixOf(src.path)):
			err = badCopy("a folder cannot be copied or moved into itself")
		default:
			// Every file first, so a request the caller may not make in full changes nothing.
			err = h.opts.Auth.Authorize(r, target, p.dst, auth.Deploy)
			if err == nil && move {
				err = h.opts.Auth.Authorize(r, srcRp, p.src, auth.Delete)
			}
		}
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	done := map[bool]string{false: "copied", true: "moved"}[move]
	if o.dry {
		h.copied(w, fmt.Sprintf("dry run: %d files would be %s from %s:%s to %s:%s", len(pairs), done, src.key,
			"/"+src.path, o.to.key, "/"+o.to.path))
		return
	}
	r = r.WithContext(audit.WithAPI(r.Context(), API))
	var failed []ErrorItem
	n := 0
	for _, p := range pairs {
		status, msg := h.copyOne(r, srcRp, dstRp, p, move)
		if status != 0 {
			if len(failed) < maxCopyErrors {
				failed = append(failed, ErrorItem{Status: status, Message: p.src + ": " + msg})
			}
			if o.failFast {
				break
			}
			continue
		}
		n++
	}
	if len(failed) > 0 {
		failed[0].Message = fmt.Sprintf("%d of %d files %s; %s", n, len(pairs), done, failed[0].Message)
		secure(w.Header())
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(failed[0].Status)
		_ = json.NewEncoder(w).Encode(ErrorBody{Errors: failed})
		return
	}
	h.copied(w, fmt.Sprintf("%s %s:%s to %s:%s completed successfully, %d artifacts and 0 folders were %s",
		map[bool]string{false: "copying", true: "moving"}[move], src.key, "/"+src.path, o.to.key, "/"+o.to.path,
		n, done))
}

// copyTarget returns the target repository if the caller may read the target path in it, or nil; err is the error
// of the source's lookup, which it returns instead without looking the target up.
func (h *Handler) copyTarget(r *http.Request, principal *auth.Principal, err error, to *fileRequest) (
	*repo.Repository, error) {
	if err != nil {
		return nil, err
	}
	rp, err := h.readableAt(r, principal, to.key, to.path)
	if err != nil || rp == nil {
		return nil, err
	}
	if h.cacheKey(to.key, rp) {
		return nil, errCacheWrite
	}
	return rp, nil
}

func (h *Handler) copied(w http.ResponseWriter, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(http.StatusOK)
	_ = json.NewEncoder(w).Encode(moveResult{Messages: []moveMessage{{Level: "INFO", Message: msg}}})
}

// copySources returns the source's files the caller may read: the file it names, or the files of the folder it
// names, bounded as a folder delete is; folder reports which.
func (h *Handler) copySources(r *http.Request, rp *repo.Repository, src *fileRequest) ([]string, bool, error) {
	if !src.folder && src.path != "" {
		_, err := h.opts.Services.Artifacts.Get(r.Context(), rp.ID, src.path)
		if err == nil {
			return []string{src.path}, false, nil
		}
		if !errors.Is(err, artifact.ErrNotFound) {
			return nil, false, err
		}
	}
	files, err := h.folderFiles(r, rp, src.path)
	return files, true, err
}

// copyOne copies one file through the target format's handler and, for a move, deletes the source through its own.
// It returns the status and message of a failure, or 0.
func (h *Handler) copyOne(r *http.Request, srcRp, dstRp *repo.Repository, p copyPair, move bool) (int, string) {
	ctx := r.Context()
	fail := func(err error) (int, string) {
		status := httpx.Status(err)
		return status, httpx.Message(&recorder{header: http.Header{}}, h.opts.Log, status, err)
	}
	a, err := h.opts.Services.Artifacts.Get(ctx, srcRp.ID, p.src)
	if err != nil {
		return fail(err) // deleted meanwhile
	}
	if blocked, msg, err := h.gateBlocks(r, srcRp, a); err != nil {
		return http.StatusServiceUnavailable, "vulnerability check unavailable; try again"
	} else if blocked {
		return http.StatusForbidden, msg
	}
	props, err := h.opts.Services.Artifacts.Properties(ctx, a.ID)
	if err != nil {
		return fail(err)
	}
	rc, err := h.opts.Services.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return fail(err)
	}
	defer func() { _ = rc.Close() }()
	// The caller is the request's principal, resolved once by the auth middleware and kept in its context, which the
	// handler's own checks read: the headers below are only what a deploy uses besides. (Under the prefix every
	// credential is in Authorization; a session cookie is dropped, so it never authenticates here.)
	d := r.Clone(artifact.WithDeployProperties(ctx, props))
	d.Method = http.MethodPut
	d.Header = http.Header{}
	for _, k := range []string{"Authorization", "User-Agent", "X-Forwarded-For", "X-Real-Ip"} {
		if v := r.Header.Values(k); len(v) > 0 {
			d.Header[k] = v
		}
	}
	d.Header.Set(headerSHA256, strings.TrimPrefix(a.Digest, "sha256:"))
	if a.ContentType != "" {
		d.Header.Set("Content-Type", a.ContentType)
	}
	rec := &recorder{header: http.Header{}}
	h.delegate(rec, d, dstRp.Format, dstRp.Name, p.dst, rc, a.Size)
	if status, msg, failed := rec.failure(); failed {
		return status, msg
	}
	if !move {
		return 0, ""
	}
	d = r.Clone(ctx)
	d.Method = http.MethodDelete
	rec = &recorder{header: http.Header{}}
	h.delegate(rec, d, srcRp.Format, srcRp.Name, p.src, nil, 0)
	if status, msg, failed := rec.failure(); failed {
		return status, "copied, but the source was not deleted: " + msg
	}
	return 0, ""
}
