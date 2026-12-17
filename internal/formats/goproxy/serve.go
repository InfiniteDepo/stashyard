// SPDX-License-Identifier: Apache-2.0

package goproxy

import (
	"archive/zip"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"
	"time"

	"golang.org/x/mod/modfile"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"
	modzip "golang.org/x/mod/zip"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

// info is a version's .info document.
type info struct {
	Version string    `json:"Version"`
	Time    time.Time `json:"Time"`
}

var contentTypes = map[string]string{".info": "application/json", ".mod": "text/plain; charset=utf-8", ".zip": "application/zip"}

// serve answers .info, .mod and .zip requests. Only zips go through the vulnerability gate: the go command reads
// the .mod of every version in the module graph, including versions it never builds.
func (h *handler) serve(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, version, ext string) {
	if err := h.authorize(r, rp, m, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if !canonical(version) {
		// A query such as a branch name: only remotes resolve it, through their upstream, to a .info.
		if ext != ".info" {
			h.fail(w, fmt.Errorf("%w: %s is not a canonical version", httpx.ErrNotFound, version))
			return
		}
		b, err := h.query(r, rp, m, version, 0, false)
		if err != nil {
			h.fail(w, err)
			return
		}
		writeBody(w, r, contentTypes[".info"], b)
		return
	}
	a, err := h.resolve(r, rp, m, version, ext, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if a.ContentType == "" || a.ContentType == "application/octet-stream" {
		a.ContentType = contentTypes[ext]
	}
	if ext == ".zip" {
		format.ServeArtifact(w, r, h.svc, rp, a)
		return
	}
	format.StreamArtifact(w, r, h.svc, a)
}

func writeBody(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- a version list, .info or checksum database document, not HTML, served with nosniff
	}
}

// resolve finds a version's file: stored, fetched by a remote, or from the first virtual member that has it. A
// module that a local member hosts is never taken from a remote member (dependency confusion).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, m mod, version, ext string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, m.file(version, ext))
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, m) {
			return nil, fmt.Errorf("%w: %s@%s", artifact.ErrNotFound, m.path, version)
		}
		return h.remoteFile(ctx, rp, m, version, ext)
	case repo.Virtual:
		members, err := h.members(r, rp, &m, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), m, depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, mr := range members {
			a, err := h.resolve(r, mr, m, version, ext, depth+1, localOnly)
			if err == nil {
				return a, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s@%s", artifact.ErrNotFound, m.path, version)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// query resolves a non-canonical version query through the first remote that answers it.
func (h *handler) query(r *http.Request, rp *repo.Repository, m mod, q string, depth int, localOnly bool) ([]byte, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, m) || rp.Remote.Offline {
			break
		}
		return h.remoteQuery(ctx, rp, m, q)
	case repo.Virtual:
		members, err := h.members(r, rp, &m, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), m, depth+1); err != nil {
				return nil, err
			}
		}
		for _, mr := range members {
			if b, err := h.query(r, mr, m, q, depth+1, localOnly); err == nil || !isNotFound(err) {
				return b, err
			}
		}
	}
	return nil, fmt.Errorf("%w: %s@%s", artifact.ErrNotFound, m.path, q)
}

// versions lists a module's versions in rp (pseudo-versions too, for local repositories). found is false if rp
// does not have the module at all.
func (h *handler) versions(r *http.Request, rp *repo.Repository, m mod, depth int, localOnly bool) (vs []string, found bool, err error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		after := ""
		for {
			page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, m.esc+"/@v/", 1, after, 1000)
			if err != nil {
				return nil, false, err
			}
			for _, a := range page {
				// A version is listed by its .zip: cleanup deletes the .info and .mod with it, never before.
				ev, ok := strings.CutSuffix(a.Path[len(m.esc)+len("/@v/"):], ".zip")
				if v, err := module.UnescapeVersion(ev); ok && err == nil {
					vs = append(vs, v)
				}
			}
			if len(page) < 1000 {
				return vs, len(vs) > 0, nil
			}
			after = page[len(page)-1].Path
		}
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, m) {
			return nil, false, nil
		}
		b, err := h.remoteList(ctx, rp, m)
		if isNotFound(err) {
			return nil, false, nil
		}
		if err != nil {
			return nil, false, err
		}
		return parseList(b), true, nil
	case repo.Virtual:
		members, err := h.members(r, rp, &m, depth)
		if err != nil {
			return nil, false, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), m, depth+1); err != nil {
				return nil, false, err
			}
		}
		seen := map[string]bool{}
		var firstErr error
		for _, mr := range members {
			mvs, ok, err := h.versions(r, mr, m, depth+1, localOnly)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			found = found || ok
			for _, v := range mvs {
				if !seen[v] {
					seen[v] = true
					vs = append(vs, v)
				}
			}
		}
		if !found && firstErr != nil {
			return nil, false, firstErr
		}
		return vs, found, nil
	}
	return nil, false, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

func (h *handler) list(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod) {
	if err := h.authorize(r, rp, m, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	vs, found, err := h.versions(r, rp, m, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if !found {
		h.fail(w, fmt.Errorf("%w: module %s", httpx.ErrNotFound, m.path))
		return
	}
	var tagged []string
	for _, v := range vs {
		if !module.IsPseudoVersion(v) {
			tagged = append(tagged, v)
		}
	}
	semver.Sort(tagged)
	var b strings.Builder
	for _, v := range tagged {
		b.WriteString(v + "\n")
	}
	writeBody(w, r, "text/plain; charset=utf-8", []byte(b.String()))
}

// parseList reads a version list (@v/list): one version per line; lines that are not canonical versions are
// left out.
func parseList(b []byte) []string {
	var vs []string
	for line := range strings.SplitSeq(string(b), "\n") {
		if v := strings.TrimSpace(line); canonical(v) {
			vs = append(vs, v)
		}
	}
	return vs
}

// pickLatest is the version @latest names: the highest release, else the highest prerelease, else the highest
// pseudo-version.
func pickLatest(vs []string) string {
	best := ""
	rank := func(v string) int {
		switch {
		case module.IsPseudoVersion(v):
			return 0
		case semver.Prerelease(strings.TrimSuffix(v, "+incompatible")) != "":
			return 1
		}
		return 2
	}
	for _, v := range vs {
		if best == "" || rank(v) > rank(best) || (rank(v) == rank(best) && semver.Compare(v, best) > 0) {
			best = v
		}
	}
	return best
}

func (h *handler) latest(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod) {
	if err := h.authorize(r, rp, m, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	b, err := h.latestInfo(r, rp, m, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeBody(w, r, contentTypes[".info"], b)
}

// latestInfo returns the .info of a module's latest version in rp: from its versions, or a remote's upstream
// @latest (which also answers for modules without tags).
func (h *handler) latestInfo(r *http.Request, rp *repo.Repository, m mod, depth int, localOnly bool) ([]byte, error) {
	ctx := r.Context()
	if rp.Kind == repo.Remote {
		if localOnly || !allowed(rp.Remote, m) {
			return nil, fmt.Errorf("%w: module %s", artifact.ErrNotFound, m.path)
		}
		return h.remoteLatest(ctx, rp, m)
	}
	vs, _, err := h.versions(r, rp, m, depth, localOnly)
	if err != nil {
		return nil, err
	}
	if v := pickLatest(vs); v != "" {
		a, err := h.resolve(r, rp, m, v, ".info", depth, localOnly)
		if err != nil {
			return nil, err
		}
		return h.read(ctx, a, 1<<20)
	}
	if rp.Kind == repo.Virtual {
		members, err := h.members(r, rp, &m, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), m, depth+1); err != nil {
				return nil, err
			}
		}
		for _, mr := range members {
			if b, err := h.latestInfo(r, mr, m, depth+1, localOnly); err == nil || !isNotFound(err) {
				return b, err
			}
		}
	}
	return nil, fmt.Errorf("%w: module %s", artifact.ErrNotFound, m.path)
}

// read returns a stored artifact's content, at most maxSize bytes.
func (h *handler) read(ctx context.Context, a *artifact.Artifact, maxSize int64) ([]byte, error) {
	if a.Size > maxSize {
		return nil, fmt.Errorf("%s is too large", a.Path)
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}

// maxZip is the module zip size limit the go command enforces.
const maxZip = modzip.MaxZipFile

// upload stores a module zip uploaded with PUT, after checking it as the go command would (paths under
// module@version/, sizes, file names), and derives the .mod (the zip's go.mod) and .info.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, version string) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	if rp.Kind != repo.Local {
		h.fail(w, fmt.Errorf("%w: upload to a local repository", httpx.ErrMethod))
		return
	}
	if err := h.authorize(r, rp, m, auth.Deploy); err != nil {
		h.fail(w, err)
		return
	}
	if err := module.Check(m.path, version); err != nil || !canonical(version) || module.IsPseudoVersion(version) {
		h.fail(w, fmt.Errorf("%w: %s is not a valid release version of %s", httpx.ErrBadRequest, version, m.path))
		return
	}
	limit := int64(maxZip)
	if rp.Local.MaxUploadSize > 0 {
		limit = min(limit, rp.Local.MaxUploadSize)
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: limit})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	gomod, err := h.checkZip(ctx, upl, m, version)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	zipPath := m.file(version, ".zip")
	pkg := &artifact.Package{PURL: m.purl(version)}
	digest := upl.Digest
	infoDoc, err := json.Marshal(info{Version: version, Time: time.Now().UTC().Truncate(time.Second)})
	if err != nil {
		h.fail(w, err)
		return
	}
	// The .mod and .info first, the .zip last: versions are listed by their .zip, so an interrupted upload is not
	// listed, and the next one finishes it. Uploads of a version run one at a time across the cluster.
	retried := false
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, rp.ID, zipPath)
		switch {
		case err == nil && old.Digest == digest:
			a, retried = old, true // the same zip again: a retried upload (writing a missing .mod or .info)
			for _, ext := range []string{".mod", ".info"} {
				if _, err := h.svc.Artifacts.Get(ctx, rp.ID, m.file(version, ext)); err != nil {
					retried = false
				}
			}
			if retried {
				return nil
			}
		case err == nil && !rp.Local.CanOverwrite(zipPath):
			return fmt.Errorf("%w: %s@%s already exists", artifact.ErrExists, m.path, version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		for _, f := range []struct {
			ext  string
			body []byte
		}{{".mod", gomod}, {".info", infoDoc}} {
			u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(f.body), blob.Expect{Size: int64(len(f.body))})
			if err == nil {
				_, err = h.svc.Artifacts.Put(ctx, rp.ID, m.file(version, f.ext), u, artifact.PutOptions{
					ContentType: contentTypes[f.ext], Overwrite: true, Package: pkg, UploadedBy: h.svc.Auth.Actor(r)})
			}
			if err != nil {
				return err
			}
		}
		if a != nil { // the zip was there: only its .mod or .info was missing
			return nil
		}
		a, err = h.svc.Artifacts.Put(ctx, rp.ID, zipPath, upl, artifact.PutOptions{ContentType: "application/zip",
			Overwrite: rp.Local.CanOverwrite(zipPath), Package: pkg, UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", rp.Name, zipPath)
	if err != nil {
		h.fail(w, err)
		return
	}
	if retried {
		w.WriteHeader(http.StatusCreated)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("module uploaded", "repo", rp.Name, "path", zipPath, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+zipPath, true, map[string]any{"digest": a.Digest, "size": a.Size})
	w.WriteHeader(http.StatusCreated)
}

// checkZip validates an uploaded module zip and returns its go.mod (a minimal one if the zip has none, as the go
// command assumes for modules without one).
func (h *handler) checkZip(ctx context.Context, upl *blob.Upload, m mod, version string) ([]byte, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "stashyard-gomod-*.zip")
	if err != nil {
		return nil, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return nil, err
	}
	// Hardening: count the entries before CheckZip loads the central directory (it caps sizes, not entries).
	if err := unpack.ZipEntries(tmp, n, unpack.MaxEntries); errors.Is(err, unpack.ErrTooLarge) {
		return nil, err
	}
	mv := module.Version{Path: m.path, Version: version}
	if _, err := modzip.CheckZip(mv, tmp.Name()); err != nil {
		return nil, err
	}
	zr, err := zip.OpenReader(tmp.Name())
	if err != nil {
		return nil, err
	}
	defer func() { _ = zr.Close() }()
	f, err := zr.Open(m.path + "@" + version + "/go.mod")
	if errors.Is(err, os.ErrNotExist) {
		return []byte("module " + modfile.AutoQuote(m.path) + "\n"), nil
	}
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	b, err := io.ReadAll(io.LimitReader(f, modzip.MaxGoMod+1))
	if err != nil {
		return nil, err
	}
	if len(b) > modzip.MaxGoMod {
		return nil, errors.New("go.mod is too large")
	}
	if p := modfile.ModulePath(b); p != m.path {
		return nil, fmt.Errorf("go.mod declares module %q, not %q", p, m.path)
	}
	return b, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, version string) {
	if err := h.authorize(r, rp, m, auth.Delete); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind != repo.Local {
		h.fail(w, fmt.Errorf("%w: delete from the local repository instead", httpx.ErrMethod))
		return
	}
	ctx := r.Context()
	if err := h.svc.Artifacts.Delete(ctx, rp.ID, m.file(version, ".zip")); err != nil {
		h.fail(w, err)
		return
	}
	for _, ext := range []string{".mod", ".info"} {
		if err := h.svc.Artifacts.Delete(ctx, rp.ID, m.file(version, ext)); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, err)
			return
		}
	}
	h.svc.Log.Info("module version deleted", "repo", rp.Name, "module", m.path, "version", version)
	h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+m.file(version, ".zip"), true, nil)
	w.WriteHeader(http.StatusNoContent)
}
