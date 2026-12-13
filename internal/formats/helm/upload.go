// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// upload handles the ChartMuseum upload API: the chart archive as the body, or a form with a chart file and an
// optional prov (provenance) file. The archive streams to storage, then its Chart.yaml names the version.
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
	var chartUpl, provUpl *blob.Upload
	defer func() {
		for _, u := range []*blob.Upload{chartUpl, provUpl} {
			if u != nil {
				u.Discard(ctx)
			}
		}
	}()
	chartExp := blob.Expect{Size: -1, MaxSize: maxChart}
	if target.Local.MaxUploadSize > 0 {
		chartExp.MaxSize = min(chartExp.MaxSize, target.Local.MaxUploadSize)
	}
	if mt, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type")); strings.HasPrefix(mt, "multipart/") {
		mr, err := r.MultipartReader()
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		for {
			part, err := mr.NextPart()
			if err != nil {
				break
			}
			switch {
			case part.FormName() == "chart" && chartUpl == nil:
				chartUpl, err = h.svc.Blobs.Ingest(ctx, part, chartExp)
			case part.FormName() == "prov" && provUpl == nil:
				provUpl, err = h.svc.Blobs.Ingest(ctx, part, blob.Expect{Size: -1, MaxSize: maxProv})
			}
			if err != nil {
				h.fail(w, err)
				return
			}
		}
	} else if chartUpl, err = h.svc.Blobs.Ingest(ctx, r.Body, chartExp); err != nil {
		h.fail(w, err)
		return
	}
	if chartUpl == nil {
		h.fail(w, fmt.Errorf("%w: the form has no chart", httpx.ErrBadRequest))
		return
	}
	rc, err := chartUpl.Open(ctx)
	if err != nil {
		h.fail(w, err)
		return
	}
	fields, err := readChart(rc)
	_ = rc.Close()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	name, version := fields["name"].(string), fields["version"].(string)
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, name, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	fields["digest"] = strings.TrimPrefix(chartUpl.Digest, "sha256:")
	fields["created"] = time.Now().UTC().Format(time.RFC3339Nano)
	delete(fields, "urls")
	meta, err := json.Marshal(fields)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: Chart.yaml: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	pkg := &artifact.Package{PURL: purlOf(name, version)}
	p := chartPath(name, version)
	// The provenance file first, the archive last: versions are listed by their archive, so an interrupted upload
	// is not listed. Uploads of a version run one at a time across the cluster.
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		exists := err == nil
		switch {
		case exists && old.Digest == chartUpl.Digest:
			a = old // the same chart again: a retried upload (adding its provenance file if sent)
		case exists && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: chart %s %s already exists", artifact.ErrExists, name, version)
		case exists && !target.Local.CanOverwrite(p+".prov"):
			// Replacing the chart replaces or removes its provenance file: that must be allowed too, if there is one.
			if _, perr := h.svc.Artifacts.Get(ctx, target.ID, p+".prov"); perr == nil {
				return fmt.Errorf("%w: chart %s %s has a provenance file that may not be replaced", artifact.ErrExists, name, version)
			} else if !errors.Is(perr, artifact.ErrNotFound) {
				return perr
			}
		case !exists && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		switch {
		case provUpl != nil:
			// A published version's provenance file is as immutable as its chart; one left by an upload that
			// stopped before its chart was stored is not published and may be replaced.
			oldProv, err := h.svc.Artifacts.Get(ctx, target.ID, p+".prov")
			if err == nil && oldProv.Digest == provUpl.Digest {
				break // the same signature again
			}
			if err != nil && !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
			if _, err := h.svc.Artifacts.Put(ctx, target.ID, p+".prov", provUpl, artifact.PutOptions{
				ContentType: "application/pgp-signature", Overwrite: (target.Local.CanOverwrite(p) && target.Local.CanOverwrite(p+".prov")) || !exists,
				Package: pkg, UploadedBy: h.svc.Auth.Actor(r)}); err != nil {
				return err
			}
		case exists && a == nil:
			// A new chart over an old one, without a signature: the old chart's signature does not sign it.
			if err := h.svc.Artifacts.Delete(ctx, target.ID, p+".prov"); err != nil && !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
		}
		if a != nil {
			return nil
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, chartUpl, artifact.PutOptions{ContentType: "application/gzip",
			Overwrite: target.Local.CanOverwrite(p), Metadata: meta, Package: pkg, UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("chart uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, map[string]bool{"saved": true})
}

// delete removes a chart version and its provenance file.
func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	if !validName(name) || !validVersion(version) {
		h.fail(w, fmt.Errorf("%w: chart %s %s", httpx.ErrNotFound, name, version))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, name, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	ctx := r.Context()
	p := chartPath(name, version)
	if err := h.svc.Artifacts.Delete(ctx, target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	if err := h.svc.Artifacts.Delete(ctx, target.ID, p+".prov"); err != nil && !errors.Is(err, artifact.ErrNotFound) {
		h.fail(w, err)
		return
	}
	h.svc.Log.Info("chart deleted", "repo", target.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	httpx.JSON(w, http.StatusOK, map[string]bool{"deleted": true})
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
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
