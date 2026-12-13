// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"context"
	"crypto/sha1" // #nosec G505 -- Composer's dist checksum is SHA-1
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// meta is a stored version's metadata: its composer.json (with its version) and the archive's SHA-1.
type meta struct {
	Package map[string]json.RawMessage `json:"package"`
	Shasum  string                     `json:"shasum"`
}

func purlOf(name, version string) string {
	vendor, n, _ := strings.Cut(name, "/")
	return "pkg:composer/" + vendor + "/" + n + "@" + version
}

// upload stores an archive whose composer.json names the package; its version is the composer.json's, or the
// version query parameter. It is stored at <vendor>/<name>/<version>.zip.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	doc, shasum, err := uploaded(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	name, version := str(doc, "name"), str(doc, "version")
	if q := r.URL.Query().Get("version"); q != "" {
		if version != "" && version != q {
			h.fail(w, fmt.Errorf("%w: composer.json names version %s, not %s", httpx.ErrBadRequest, version, q))
			return
		}
		version = q
	}
	if !nameRE.MatchString(name) {
		h.fail(w, fmt.Errorf("%w: composer.json has no valid name (vendor/name, lowercase)", httpx.ErrBadRequest))
		return
	}
	normalized, ok := normalizeVersion(version)
	if version == "" || !versionRE.MatchString(version) || !ok {
		h.fail(w, fmt.Errorf("%w: give a version Composer reads (1.2.3, v1.2.3-beta1, dev-main, 1.x-dev) in composer.json or as ?version=", httpx.ErrBadRequest))
		return
	}
	doc["version"], _ = json.Marshal(version)
	doc["version_normalized"], _ = json.Marshal(normalized)
	p := name + "/" + version + ".zip"
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	b, err := json.Marshal(meta{Package: doc, Shasum: shasum})
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried upload
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s already exists with other content", artifact.ErrExists, p)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/zip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purlOf(name, version)},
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
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

// uploaded reads an ingested archive's composer.json and SHA-1, from a temporary copy (zip needs random access).
func uploaded(ctx context.Context, upl *blob.Upload) (map[string]json.RawMessage, string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "stashyard-composer-*.zip")
	if err != nil {
		return nil, "", err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	hs := sha1.New() // #nosec G401 -- see the import
	n, err := io.Copy(io.MultiWriter(tmp, hs), rc)
	if err != nil {
		return nil, "", err
	}
	doc, err := readComposerJSON(tmp, n)
	return doc, hex.EncodeToString(hs.Sum(nil)), err
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, key string) {
	ctx := r.Context()
	p := name + "/" + key + ".zip"
	if !nameRE.MatchString(name) || !keyRE.MatchString(key) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	if err := h.svc.Artifacts.Delete(ctx, target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// hosts reports whether a local repository among members (or nested in virtual members) holds any version of a
// package, whatever the caller may read: remote versions of it then stay hidden (dependency confusion).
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

// resolve finds a version's archive in rp: stored, cached, or (for a remote) fetched. Through a virtual
// repository, a remote member never serves a package a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, key string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := name + "/" + key + ".zip"
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteArchive(ctx, rp, name, key)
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
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, name, key, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves an archive, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, key string) {
	p := name + "/" + key + ".zip"
	if !nameRE.MatchString(name) || !keyRE.MatchString(key) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, name, key, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/zip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	switch rp.Kind {
	case repo.Local:
		return rp, nil
	case repo.Virtual:
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		t, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if t.Format != Name || t.Kind != repo.Local {
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local composer repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
