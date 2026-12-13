// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// paths of a stored package version.
func nupkgPath(id, version string) string {
	id, version = strings.ToLower(id), strings.ToLower(version)
	return id + "/" + version + "/" + id + "." + version + ".nupkg"
}

func nuspecPath(id, version string) string {
	id, version = strings.ToLower(id), strings.ToLower(version)
	return id + "/" + version + "/" + id + ".nuspec"
}

// push handles dotnet nuget push: a multipart form with the .nupkg (or the .nupkg as the body). It streams to
// storage, then the manifest is read to name the version.
func (h *handler) push(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: an API key is needed to push", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	// Deploying somewhere in both repositories is needed before the body is read; the package's own folder is
	// checked once its ID is known.
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	body := io.Reader(r.Body)
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); strings.HasPrefix(mt, "multipart/") {
		mr, err := r.MultipartReader()
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		part, err := mr.NextPart()
		if err != nil {
			h.fail(w, fmt.Errorf("%w: the form has no package", httpx.ErrBadRequest))
			return
		}
		body = part
	}
	upl, err := h.svc.Blobs.Ingest(ctx, body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	m, nuspec, err := h.uploadedManifest(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, m.ID, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	meta, err := json.Marshal(m)
	if err != nil {
		h.fail(w, err)
		return
	}
	var licenses []string
	if m.License != "" && !strings.ContainsAny(m.License, " \t\r\n") {
		licenses = []string{m.License}
	}
	pkg := &artifact.Package{PURL: purlOf(m.ID, m.Version), Licenses: licenses}
	p := nupkgPath(m.ID, m.Version)
	digest := upl.Digest
	// The .nuspec first, the .nupkg last: versions are listed by their .nupkg, so an interrupted push is not
	// listed, and the next one finishes it. Pushes of a version run one at a time across the cluster.
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == digest:
			a = old // the same package again: a retried push (rewriting its .nuspec)
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s %s already exists", artifact.ErrExists, m.ID, m.Version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(nuspec), blob.Expect{Size: int64(len(nuspec))})
		if err == nil {
			_, err = h.svc.Artifacts.Put(ctx, target.ID, nuspecPath(m.ID, m.Version), u, artifact.PutOptions{
				ContentType: "application/xml", Overwrite: true, Package: pkg, UploadedBy: h.svc.Auth.Actor(r)})
		}
		if err != nil || a != nil {
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: target.Local.CanOverwrite(p), Metadata: meta, Package: pkg, UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "push", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package pushed", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	w.WriteHeader(http.StatusCreated)
}

// uploadedManifest reads the manifest of an ingested package, from a temporary copy (zip needs random access).
func (h *handler) uploadedManifest(ctx context.Context, upl *blob.Upload) (*manifest, []byte, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "stashyard-nupkg-*.zip")
	if err != nil {
		return nil, nil, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return nil, nil, err
	}
	return readNupkg(tmp, n)
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id, version string) {
	v, ok := normalizeVersion(version)
	if !validID(id) || !ok {
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, id, version))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, id, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	ctx := r.Context()
	if err := h.svc.Artifacts.Delete(ctx, target.ID, nupkgPath(id, v)); err != nil {
		h.fail(w, err)
		return
	}
	if err := h.svc.Artifacts.Delete(ctx, target.ID, nuspecPath(id, v)); err != nil && !errors.Is(err, artifact.ErrNotFound) {
		h.fail(w, err)
		return
	}
	h.svc.Log.Info("package deleted", "repo", target.Name, "path", nupkgPath(id, v))
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+nupkgPath(id, v), true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// deployTarget resolves where a push goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local || rp.Format != Name {
		return nil, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}
