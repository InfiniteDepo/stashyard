// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// push handles gem push: the body is the .gem file. It streams to storage, then its specification is read to
// name the version.
func (h *handler) push(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to push", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	// Deploying somewhere in both repositories is needed before the body is read; the gem's own folder is checked
	// once its name is known.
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
	spec, err := h.uploadedSpec(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.authorize(r, dst, spec.Name, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	meta, err := json.Marshal(spec)
	if err != nil {
		h.fail(w, err)
		return
	}
	var licenses []string
	for _, l := range spec.Licenses {
		if l = strings.TrimSpace(l); l != "" && len(l) <= 64 && !strings.ContainsAny(l, " \t\r\n") {
			licenses = append(licenses, l)
		}
	}
	p := spec.Name + "/" + spec.fullName() + ".gem"
	digest := upl.Digest
	a, err := h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{
		ContentType: "application/octet-stream", Overwrite: target.Local.CanOverwrite(p), Metadata: meta,
		Package:    &artifact.Package{PURL: purlOf(spec.Name, spec.Version, spec.Platform), Licenses: licenses},
		UploadedBy: h.svc.Auth.Actor(r)})
	if errors.Is(err, artifact.ErrExists) {
		if old, gerr := h.svc.Artifacts.Get(ctx, target.ID, p); gerr == nil && old.Digest == digest {
			writeText(w, http.StatusOK, "Successfully registered gem: "+spec.Name+" ("+key(spec.Version, spec.Platform)+")")
			return
		}
		err = fmt.Errorf("%w: Repushing of gem versions is not allowed: %s", artifact.ErrExists, spec.fullName())
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("gem pushed", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	writeText(w, http.StatusOK, "Successfully registered gem: "+spec.Name+" ("+key(spec.Version, spec.Platform)+")")
}

func writeText(w http.ResponseWriter, status int, msg string) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, msg) // #nosec G705 -- text/plain, and the portal's nosniff applies
}

// yank handles gem yank, which sends gem_name, version and platform as a form in the DELETE body. The version
// is removed, as deleting it would.
func (h *handler) yank(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	b, err := io.ReadAll(io.LimitReader(r.Body, 64<<10))
	if err != nil {
		h.fail(w, err)
		return
	}
	form, err := url.ParseQuery(string(b))
	if err != nil {
		h.fail(w, fmt.Errorf("%w: expected a form", httpx.ErrBadRequest))
		return
	}
	for k, v := range r.URL.Query() {
		if _, ok := form[k]; !ok {
			form[k] = v
		}
	}
	name, version, platform := form.Get("gem_name"), canonicalVersion(form.Get("version")), form.Get("platform")
	if platform == "" {
		platform = "ruby"
	}
	if !validName(name) || !validVersion(version) || !validPlatform(platform) {
		h.fail(w, fmt.Errorf("%w: gem_name and version are required", httpx.ErrBadRequest))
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
	full := name + "-" + key(version, platform)
	p := name + "/" + full + ".gem"
	if err := h.svc.Artifacts.Delete(r.Context(), target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Log.Info("gem yanked", "repo", target.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	writeText(w, http.StatusOK, "Successfully deleted gem: "+name+" ("+key(version, platform)+")")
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
