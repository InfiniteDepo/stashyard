// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strings"
	"unicode"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxCookbookField caps the "cookbook" field of a share ({"category": ...}).
	maxCookbookField = 64 << 10
	// maxCategory caps a category's length.
	maxCategory = 100
)

// publisher checks that the caller is logged in and may deploy to rp and its deploy target, which it returns.
func (h *handler) publisher(r *http.Request, rp *repo.Repository, p string) (*repo.Repository, error) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to share", auth.ErrUnauthenticated) // before reading the body
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	for _, res := range []string{"", p} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, auth.Deploy); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

// readCategory reads a share's "cookbook" field, {"category": "<name>"}; Other if it gives none.
func readCategory(r io.Reader) (string, error) {
	b, err := io.ReadAll(io.LimitReader(r, maxCookbookField+1))
	if err != nil {
		return "", err
	}
	if len(b) > maxCookbookField {
		return "", errors.New(`the "cookbook" field is too large`)
	}
	var d struct {
		Category string `json:"category"`
	}
	if err := json.Unmarshal(b, &d); err != nil {
		return "", errors.New(`the "cookbook" field is not {"category": "<category>"}`)
	}
	c := strings.TrimSpace(d.Category)
	if len(c) > maxCategory || strings.ContainsFunc(c, func(r rune) bool { return !unicode.IsPrint(r) }) {
		return "", errors.New("the category is not a short line of text")
	}
	if c == "" {
		c = "Other"
	}
	return c, nil
}

// errBadShare marks a share request that is not well formed: a 400.
var errBadShare = httpx.ErrBadRequest

// ingestShare stores the tarball of a share: the multipart "tarball" field knife supermarket share sends, with its
// "cookbook" field ({"category": ...}) in either order, or the tarball itself as the body. The tarball is streamed
// to storage, so the upload limit applies to the tarball, whatever the multipart encoding adds.
func (h *handler) ingestShare(r *http.Request, limit int64) (*blob.Upload, string, error) {
	ctx := r.Context()
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct != "multipart/form-data" {
		upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: limit})
		return upl, "Other", err
	}
	mr, err := r.MultipartReader()
	if err != nil {
		return nil, "", fmt.Errorf("%w: %v", errBadShare, err) //nolint:errorlint // a 400
	}
	var upl *blob.Upload
	category := "Other"
	fail := func(err error) (*blob.Upload, string, error) {
		if upl != nil {
			upl.Discard(ctx)
		}
		return nil, "", err
	}
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return fail(fmt.Errorf("%w: %v", errBadShare, err)) //nolint:errorlint // a 400
		}
		switch part.FormName() {
		case "tarball":
			if upl != nil {
				_ = part.Close()
				return fail(fmt.Errorf(`%w: the share has more than one "tarball" field`, errBadShare))
			}
			upl, err = h.svc.Blobs.Ingest(ctx, part, blob.Expect{Size: -1, MaxSize: limit})
		case "cookbook":
			category, err = readCategory(part)
			if err != nil {
				err = fmt.Errorf("%w: %v", errBadShare, err) //nolint:errorlint // a 400
			}
		}
		_ = part.Close()
		if err != nil {
			return fail(err)
		}
	}
	if upl == nil {
		return nil, "", fmt.Errorf(`%w: the share has no "tarball" field`, errBadShare)
	}
	return upl, category, nil
}

// uploadedMetadata reads a stored upload's cookbook metadata.
func uploadedMetadata(ctx context.Context, upl *blob.Upload) (*meta, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return readCookbook(rc)
}

// upload stores a cookbook version shared with POST /api/v1/cookbooks, at <name>/<name>-<version>.tgz by what its
// metadata gives. A version is immutable unless local.allowOverwrite: the same tarball again succeeds (a retried
// share), another is refused with 409, in words knife recognises.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, "")
	if err != nil {
		h.fail(w, err)
		return
	}
	upl, category, err := h.ingestShare(r, target.Local.MaxUploadSize)
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	m, err := uploadedMetadata(ctx, upl)
	if err == nil {
		for dep := range m.Dependencies {
			if !nameRE.MatchString(dep) {
				err = fmt.Errorf("the metadata depends on %q, which is not a cookbook name", dep)
				break
			}
		}
	}
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	m.Category = category
	p := archivePath(m.Name, m.Version)
	if _, err := h.publisher(r, rp, p); err != nil {
		h.fail(w, err)
		return
	}
	b, _ := json.Marshal(m)
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same tarball again: a retried share
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: Version already exists: %s %s is already shared with other content", artifact.ErrExists, m.Name, m.Version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purl(m.Name, m.Version)},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("cookbook shared", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	writeJSON(w, http.StatusCreated, map[string]string{"uri": h.apiURL(r, rp) + "/cookbooks/" + m.Name,
		"name": m.Name, "version": m.Version})
}

// deletable resolves where a delete goes and checks the caller may delete each path there.
func (h *handler) deletable(r *http.Request, rp *repo.Repository, paths ...string) (*repo.Repository, error) {
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	// Delete somewhere in the repositories first, so that a caller without it learns nothing of what they hold.
	for _, p := range append([]string{""}, paths...) {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, p, auth.Delete); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

func (h *handler) deleted(r *http.Request, target *repo.Repository, p string) {
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
}

// delete deletes one version from a local repository.
func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	p := archivePath(name, version)
	target, err := h.deletable(r, rp, p)
	if err == nil {
		err = h.svc.Artifacts.Delete(r.Context(), target.ID, p)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.deleted(r, target, p)
	writeJSON(w, http.StatusOK, map[string]string{"name": name, "version": version})
}

// unshare deletes every version of a cookbook from a local repository, as knife supermarket unshare asks; the
// caller needs delete on each.
func (h *handler) unshare(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	target, err := h.deletable(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	stored, err := h.stored(r, target, name)
	if err == nil && len(stored) == 0 {
		err = fmt.Errorf("%w: cookbook %s", artifact.ErrNotFound, name)
	}
	var paths []string
	for v := range stored {
		paths = append(paths, archivePath(name, v))
	}
	if err == nil {
		_, err = h.deletable(r, rp, paths...)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	versions := []string{}
	for v := range stored {
		p := archivePath(name, v)
		if err := h.svc.Artifacts.Delete(r.Context(), target.ID, p); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			h.fail(w, err)
			return
		}
		h.deleted(r, target, p)
		versions = append(versions, v)
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": name, "versions": versions})
}

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// hosts reports whether a local repository among members (or nested in virtual members) holds any version of a
// cookbook, whatever the caller may read: remote versions of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, name+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), name, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// hostedNames adds every cookbook a local repository among members (or nested) holds, whatever the caller may read.
func (h *handler) hostedNames(ctx context.Context, members []*repo.Repository, depth int, out map[string]bool) error {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.listAll(ctx, m.ID, "")
			if err != nil {
				return err
			}
			for _, a := range page {
				if n, _, ok := strings.Cut(a.Path, "/"); ok && nameRE.MatchString(n) {
					out[n] = true
				}
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if err := h.hostedNames(ctx, h.allMembers(ctx, m), depth+1, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// catalog gathers every cookbook in rp with the versions the caller may read, into out; hidden are cookbooks whose
// remote versions a local repository of an enclosing virtual repository overrides.
func (h *handler) catalog(r *http.Request, rp *repo.Repository, depth int, chain []*repo.Repository, hidden map[string]bool, out map[string]map[string]release) error {
	ctx := r.Context()
	chain = h.chainOf(r, rp, chain)
	readable := h.readableFn(r, chain)
	add := func(name string, rel release) {
		if out[name] == nil {
			out[name] = map[string]release{}
		}
		if _, ok := out[name][rel.Version]; !ok {
			out[name][rel.Version] = rel
		}
	}
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, "")
		if err != nil {
			return err
		}
		for _, a := range page {
			if n, v, ok := parseArchivePath(a.Path); ok && readable(n, v) {
				add(n, storedRelease(a, v))
			}
		}
	case repo.Remote:
		u, err := h.remoteUniverse(ctx, rp)
		if isNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		for name, versions := range u.Cookbooks {
			if hidden[name] || !allowed(rp.Remote, name) {
				continue
			}
			for v, e := range versions {
				if readable(name, v) {
					add(name, release{Version: v, Dependencies: e.Dependencies})
				}
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil
		}
		hid := map[string]bool{}
		for n := range hidden {
			hid[n] = true
		}
		if err := h.hostedNames(ctx, h.allMembers(ctx, rp), depth+1, hid); err != nil {
			return err
		}
		members := h.members(r, rp)
		for _, local := range []bool{true, false} {
			for _, m := range members {
				if (m.Kind == repo.Remote) == local {
					continue
				}
				if err := h.catalog(r, m, depth+1, chain, hid, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// resolve finds a version's tarball in rp: stored, cached, or (for a remote) fetched. Through a virtual repository,
// a remote member never serves a cookbook a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := archivePath(name, version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteArchive(ctx, rp, name, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, local := range []bool{true, false} {
			for _, m := range h.allMembers(ctx, rp) {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
					continue
				}
				a, err := h.resolve(r, m, name, version, depth+1, localOnly)
				if err == nil {
					return a, nil
				}
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a version's tarball, through the vulnerability gate. "latest" is the newest version the caller
// may read.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string, latest bool) {
	if latest {
		rs, err := h.releasesOf(r, rp, name)
		if err != nil {
			h.fail(w, err)
			return
		}
		version = rs[0].Version
	}
	p := archivePath(name, version)
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, name, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}
