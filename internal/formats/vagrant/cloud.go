// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxDoc caps a box document, and maxBody an API request's body.
	maxDoc  = 8 << 20
	maxBody = 1 << 20
	// uploadTTL is how long an upload URL is valid.
	uploadTTL = time.Hour
)

// boxDoc is a local box: its description, versions and providers.
type boxDoc struct {
	Username         string        `json:"username"`
	Name             string        `json:"name"`
	ShortDescription string        `json:"short_description"`
	Description      string        `json:"description"`
	Private          bool          `json:"private"`
	Created          time.Time     `json:"created_at"`
	Updated          time.Time     `json:"updated_at"`
	Versions         []*versionDoc `json:"versions"`
}

type versionDoc struct {
	Version     string         `json:"version"`
	Status      string         `json:"status"` // unreleased, active or revoked
	Description string         `json:"description"`
	Created     time.Time      `json:"created_at"`
	Updated     time.Time      `json:"updated_at"`
	Providers   []*providerDoc `json:"providers"`
}

type providerDoc struct {
	Name                string    `json:"name"`
	Architecture        string    `json:"architecture"`
	DefaultArchitecture bool      `json:"default_architecture"`
	Hosted              bool      `json:"hosted"` // its box file is stored here
	URL                 string    `json:"url,omitempty"`
	Checksum            string    `json:"checksum,omitempty"`
	ChecksumType        string    `json:"checksum_type,omitempty"`
	Created             time.Time `json:"created_at"`
	Updated             time.Time `json:"updated_at"`
}

func (d *boxDoc) version(v string) *versionDoc {
	i := slices.IndexFunc(d.Versions, func(x *versionDoc) bool { return x.Version == v })
	if i < 0 {
		return nil
	}
	return d.Versions[i]
}

func (v *versionDoc) provider(name, arch string) *providerDoc {
	i := slices.IndexFunc(v.Providers, func(p *providerDoc) bool { return p.Name == name && p.Architecture == arch })
	if i < 0 {
		return nil
	}
	return v.Providers[i]
}

func now() time.Time { return time.Now().UTC().Truncate(time.Millisecond) }

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

// loadBox reads a local box's document.
func (h *handler) loadBox(ctx context.Context, rp *repo.Repository, b box) (*boxDoc, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, b.docPath())
	if err != nil {
		if errors.Is(err, artifact.ErrNotFound) {
			return nil, fmt.Errorf("%w: box %s", artifact.ErrNotFound, b)
		}
		return nil, err
	}
	raw, err := h.read(ctx, a, maxDoc)
	if err != nil {
		return nil, err
	}
	var d boxDoc
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, fmt.Errorf("box %s: %w", b, err)
	}
	return &d, nil
}

func (h *handler) saveBox(ctx context.Context, rp *repo.Repository, b box, d *boxDoc) error {
	raw, err := json.Marshal(d)
	if err != nil {
		return err
	}
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(raw), blob.Expect{Size: int64(len(raw))})
	if err != nil {
		return err
	}
	defer u.Discard(ctx)
	_, err = h.svc.Artifacts.Put(ctx, rp.ID, b.docPath(), u, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
	return err
}

// apiTarget resolves the local repository the Cloud API manages for rp, after checking action on rp and it, on
// the box's folder (p empty: anywhere).
func (h *handler) apiTarget(r *http.Request, rp *repo.Repository, p string, action auth.Action) (*repo.Repository, error) {
	if action != auth.Read && h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in (VAGRANT_CLOUD_TOKEN)", auth.ErrUnauthenticated)
	}
	if rp.Kind == repo.Remote {
		return nil, fmt.Errorf("%w: a remote repository has no boxes of its own (use vagrant box add)", httpx.ErrNotFound)
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	if err := h.authorizeAll(r, []*repo.Repository{rp, target}, p, action); err != nil {
		return nil, err
	}
	return target, nil
}

// change loads a box under the cluster lock, applies fn and saves the box (unless fn returns a nil document, for a
// box fn deleted). It answers with what fn returns.
func (h *handler) change(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, action auth.Action, create bool,
	fn func(target *repo.Repository, d *boxDoc) (*boxDoc, any, error)) {
	ctx := r.Context()
	target, err := h.apiTarget(r, rp, b.prefix(), action)
	if err != nil {
		h.fail(w, err)
		return
	}
	var out any
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		d, err := h.loadBox(ctx, target, b)
		switch {
		case err != nil && (!create || !isNotFound(err)):
			return err
		case err == nil && create:
			return fmt.Errorf("%w: box %s already exists", artifact.ErrExists, b)
		}
		d, out, err = fn(target, d)
		if err != nil || d == nil {
			return err
		}
		d.Updated = now()
		return h.saveBox(ctx, target, b, d)
	}, Name, "box", target.Name, b.String())
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, out)
}

// decodeFor authorizes a write before reading its body: anonymous callers, and callers without action on the
// repository anywhere, are refused before their body is parsed. change then checks the box's folder.
func (h *handler) decodeFor(w http.ResponseWriter, r *http.Request, rp *repo.Repository, action auth.Action, v any) bool {
	_, err := h.apiTarget(r, rp, "", action)
	if err == nil {
		err = decode(r, v)
	}
	if err != nil {
		h.fail(w, err)
		return false
	}
	return true
}

func decode(r *http.Request, v any) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxBody)).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", httpx.ErrBadRequest, err) //nolint:errorlint // a 400
	}
	return nil
}

// JSON forms of boxes, versions and providers, as Vagrant Cloud gives them.

func (h *handler) providerJSON(base string, b box, v *versionDoc, p *providerDoc) map[string]any {
	dl := p.URL
	if p.Hosted {
		dl = base + "/boxes/" + b.filePath(v.Version, p.Name, p.Architecture)
	}
	return map[string]any{"name": p.Name, "architecture": p.Architecture, "default_architecture": p.DefaultArchitecture,
		"hosted": p.Hosted, "checksum": p.Checksum, "checksum_type": nonEmpty(p.ChecksumType, "none"), "original_url": p.URL,
		"download_url": dl, "url": dl, "created_at": p.Created, "updated_at": p.Updated}
}

func nonEmpty(s, def string) string {
	if s == "" {
		return def
	}
	return s
}

func (h *handler) versionJSON(base string, b box, v *versionDoc) map[string]any {
	ps := []map[string]any{}
	for _, p := range v.Providers {
		ps = append(ps, h.providerJSON(base, b, v, p))
	}
	return map[string]any{"version": v.Version, "number": v.Version, "status": v.Status, "description": v.Description,
		"description_markdown": v.Description, "description_html": "", "created_at": v.Created, "updated_at": v.Updated,
		"providers": ps}
}

func (h *handler) boxJSON(base string, b box, d *boxDoc, versions bool) map[string]any {
	out := map[string]any{"tag": b.String(), "username": b.org, "name": b.name, "short_description": d.ShortDescription,
		"description": d.Description, "description_markdown": d.Description, "description_html": "", "private": d.Private,
		"downloads": 0, "created_at": d.Created, "updated_at": d.Updated, "current_version": nil}
	vs := slices.Clone(d.Versions)
	sortVersions(vs, func(v *versionDoc) string { return v.Version })
	for _, v := range vs {
		if v.Status == "active" {
			out["current_version"] = h.versionJSON(base, b, v)
			break
		}
	}
	if versions {
		all := []map[string]any{}
		for _, v := range vs {
			all = append(all, h.versionJSON(base, b, v))
		}
		out["versions"] = all
	}
	return out
}

// authenticate answers for the caller, as vagrant cloud checks a token.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request) {
	actor := h.svc.Auth.Actor(r)
	if actor == "anonymous" {
		h.fail(w, fmt.Errorf("%w: invalid or missing token", auth.ErrUnauthenticated))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"user": map[string]any{"username": actor}})
}

// organization lists an organization's boxes the caller may read (vagrant cloud publish looks its box up here).
func (h *handler) organization(w http.ResponseWriter, r *http.Request, rp *repo.Repository, org string) {
	ctx := r.Context()
	target, err := h.apiTarget(r, rp, "", auth.Read)
	if err != nil {
		h.fail(w, err)
		return
	}
	paths, err := h.svc.Artifacts.Paths(ctx, target.ID, dirMeta+"/boxes/"+org+"/", 10000)
	if err != nil {
		h.fail(w, err)
		return
	}
	boxes := []map[string]any{}
	for _, p := range paths {
		name, ok := strings.CutSuffix(strings.TrimPrefix(p.Path, dirMeta+"/boxes/"+org+"/"), ".json")
		b := box{org, name}
		if !ok || !validBox(org, name) || h.authorizeAll(r, []*repo.Repository{rp, target}, b.prefix(), auth.Read) != nil {
			continue
		}
		d, err := h.loadBox(ctx, target, b)
		if err != nil {
			continue // deleted meanwhile
		}
		boxes = append(boxes, h.boxJSON(h.baseURL(r, rp), b, d, false))
	}
	writeJSON(w, http.StatusOK, map[string]any{"username": org, "avatar_url": "", "profile_html": "", "profile_markdown": "",
		"boxes": boxes})
}

type boxBody struct {
	Box struct {
		Username         string  `json:"username"`
		Name             string  `json:"name"`
		ShortDescription *string `json:"short_description"`
		Description      *string `json:"description"`
		IsPrivate        *bool   `json:"is_private"`
	} `json:"box"`
}

func (q *boxBody) apply(d *boxDoc) {
	if q.Box.ShortDescription != nil {
		d.ShortDescription = *q.Box.ShortDescription
	}
	if q.Box.Description != nil {
		d.Description = *q.Box.Description
	}
	if q.Box.IsPrivate != nil {
		d.Private = *q.Box.IsPrivate
	}
}

func (h *handler) createBox(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	var q boxBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	b := newBox(q.Box.Username, q.Box.Name)
	if !validBox(b.org, b.name) {
		h.fail(w, fmt.Errorf("%w: a box needs a username and a name (letters, digits, '.', '_' and '-')", httpx.ErrBadRequest))
		return
	}
	h.change(w, r, rp, b, auth.Deploy, true, func(_ *repo.Repository, _ *boxDoc) (*boxDoc, any, error) {
		t := now()
		d := &boxDoc{Username: b.org, Name: b.name, Created: t, Updated: t, Versions: []*versionDoc{}}
		q.apply(d)
		h.svc.Audit.Audit(r, "vagrant.box.create", b.String(), true, nil)
		return d, h.boxJSON(h.baseURL(r, rp), b, d, true), nil
	})
}

func (h *handler) getBox(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box) {
	target, err := h.apiTarget(r, rp, b.prefix(), auth.Read)
	if err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.loadBox(r.Context(), target, b)
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, http.StatusOK, h.boxJSON(h.baseURL(r, rp), b, d, true))
}

func (h *handler) updateBox(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box) {
	var q boxBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	h.change(w, r, rp, b, auth.Deploy, false, func(_ *repo.Repository, d *boxDoc) (*boxDoc, any, error) {
		q.apply(d)
		return d, h.boxJSON(h.baseURL(r, rp), b, d, true), nil
	})
}

// deleteFiles deletes the box files under p in target.
func (h *handler) deleteFiles(ctx context.Context, target *repo.Repository, p string) error {
	for {
		paths, err := h.svc.Artifacts.Paths(ctx, target.ID, p, 1000)
		if err != nil || len(paths) == 0 {
			return err
		}
		for _, x := range paths {
			if err := h.svc.Artifacts.Delete(ctx, target.ID, x.Path); err != nil && !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
		}
	}
}

func (h *handler) deleteBox(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box) {
	ctx := r.Context()
	h.change(w, r, rp, b, auth.Delete, false, func(target *repo.Repository, d *boxDoc) (*boxDoc, any, error) {
		out := h.boxJSON(h.baseURL(r, rp), b, d, true)
		if err := h.deleteFiles(ctx, target, b.prefix()); err != nil {
			return nil, nil, err
		}
		if err := h.svc.Artifacts.Delete(ctx, target.ID, b.docPath()); err != nil {
			return nil, nil, err
		}
		h.gateChanged()
		h.svc.Audit.Audit(r, "vagrant.box.delete", b.String(), true, nil)
		return nil, out, nil
	})
}

func (h *handler) gateChanged() {
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
}

type versionBody struct {
	Version struct {
		Version     string  `json:"version"`
		Description *string `json:"description"`
	} `json:"version"`
}

func (h *handler) createVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box) {
	var q versionBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	v := q.Version.Version
	if !versionRE.MatchString(v) {
		h.fail(w, fmt.Errorf("%w: %q is not a version (such as 1.2.3)", httpx.ErrBadRequest, v))
		return
	}
	h.change(w, r, rp, b, auth.Deploy, false, func(_ *repo.Repository, d *boxDoc) (*boxDoc, any, error) {
		if d.version(v) != nil {
			return nil, nil, fmt.Errorf("%w: %s %s already exists", artifact.ErrExists, b, v)
		}
		t := now()
		vd := &versionDoc{Version: v, Status: "unreleased", Created: t, Updated: t, Providers: []*providerDoc{}}
		if q.Version.Description != nil {
			vd.Description = *q.Version.Description
		}
		d.Versions = append(d.Versions, vd)
		return d, h.versionJSON(h.baseURL(r, rp), b, vd), nil
	})
}

// withVersion runs fn on a version of a box, under change.
func (h *handler) withVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v string, action auth.Action,
	fn func(target *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error)) {
	h.change(w, r, rp, b, action, false, func(target *repo.Repository, d *boxDoc) (*boxDoc, any, error) {
		vd := d.version(v)
		if vd == nil {
			return nil, nil, fmt.Errorf("%w: %s has no version %s", artifact.ErrNotFound, b, v)
		}
		return fn(target, d, vd)
	})
}

func (h *handler) getVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v string) {
	target, err := h.apiTarget(r, rp, b.prefix(), auth.Read)
	if err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.loadBox(r.Context(), target, b)
	if err != nil {
		h.fail(w, err)
		return
	}
	vd := d.version(v)
	if vd == nil {
		h.fail(w, fmt.Errorf("%w: %s has no version %s", artifact.ErrNotFound, b, v))
		return
	}
	writeJSON(w, http.StatusOK, h.versionJSON(h.baseURL(r, rp), b, vd))
}

func (h *handler) updateVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v string) {
	var q versionBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	h.withVersion(w, r, rp, b, v, auth.Deploy, func(_ *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error) {
		if q.Version.Description != nil {
			vd.Description = *q.Version.Description
		}
		if nv := q.Version.Version; nv != "" && nv != v {
			return nil, nil, fmt.Errorf("%w: a version cannot be renumbered", httpx.ErrBadRequest)
		}
		vd.Updated = now()
		return d, h.versionJSON(h.baseURL(r, rp), b, vd), nil
	})
}

func (h *handler) deleteVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v string) {
	ctx := r.Context()
	h.withVersion(w, r, rp, b, v, auth.Delete, func(target *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error) {
		out := h.versionJSON(h.baseURL(r, rp), b, vd)
		if err := h.deleteFiles(ctx, target, b.prefix()+v+"/"); err != nil {
			return nil, nil, err
		}
		d.Versions = slices.DeleteFunc(d.Versions, func(x *versionDoc) bool { return x == vd })
		h.gateChanged()
		h.svc.Audit.Audit(r, "vagrant.version.delete", b.String()+"@"+v, true, nil)
		return d, out, nil
	})
}

// setStatus releases or revokes a version. A version is released with at least one provider.
func (h *handler) setStatus(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, op string) {
	h.withVersion(w, r, rp, b, v, auth.Deploy, func(_ *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error) {
		switch op {
		case "release":
			if len(vd.Providers) == 0 {
				return nil, nil, fmt.Errorf("%w: %s %s has no providers to release", httpx.ErrConflict, b, v)
			}
			vd.Status = "active"
		default:
			vd.Status = "revoked"
		}
		vd.Updated = now()
		h.svc.Audit.Audit(r, "vagrant.version."+op, b.String()+"@"+v, true, nil)
		return d, h.versionJSON(h.baseURL(r, rp), b, vd), nil
	})
}

type providerBody struct {
	Provider struct {
		Name                string  `json:"name"`
		Architecture        *string `json:"architecture"`
		DefaultArchitecture *bool   `json:"default_architecture"`
		URL                 *string `json:"url"`
		Checksum            *string `json:"checksum"`
		ChecksumType        *string `json:"checksum_type"`
	} `json:"provider"`
}

// apply sets a provider's fields from a request; a URL makes it a provider whose box file is elsewhere.
func (q *providerBody) apply(p *providerDoc) error {
	if s := q.Provider.URL; s != nil && *s != "" {
		u, err := url.Parse(*s)
		if err != nil || (u.Scheme != "https" && u.Scheme != "http") || u.Host == "" {
			return fmt.Errorf("%w: url must be an http(s) URL", httpx.ErrBadRequest)
		}
		p.URL, p.Hosted = *s, false
	}
	if q.Provider.Checksum != nil {
		p.Checksum = strings.ToLower(*q.Provider.Checksum)
	}
	if q.Provider.ChecksumType != nil {
		p.ChecksumType = strings.ToLower(*q.Provider.ChecksumType)
	}
	if q.Provider.DefaultArchitecture != nil {
		p.DefaultArchitecture = *q.Provider.DefaultArchitecture
	}
	return nil
}

func archOf(q *providerBody, def string) (string, error) {
	a := def
	if q.Provider.Architecture != nil && *q.Provider.Architecture != "" {
		a = *q.Provider.Architecture
	}
	if !archRE.MatchString(a) {
		return "", fmt.Errorf("%w: %q is not an architecture", httpx.ErrBadRequest, a)
	}
	return a, nil
}

func (h *handler) createProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v string) {
	var q providerBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	arch, err := archOf(&q, "unknown")
	if err == nil && !providerRE.MatchString(q.Provider.Name) {
		err = fmt.Errorf("%w: %q is not a provider name", httpx.ErrBadRequest, q.Provider.Name)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.withVersion(w, r, rp, b, v, auth.Deploy, func(_ *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error) {
		if vd.provider(q.Provider.Name, arch) != nil {
			return nil, nil, fmt.Errorf("%w: %s %s already has %s for %s", artifact.ErrExists, b, v, q.Provider.Name, arch)
		}
		t := now()
		// The first architecture of a provider is its default unless said otherwise.
		first := !slices.ContainsFunc(vd.Providers, func(p *providerDoc) bool { return p.Name == q.Provider.Name })
		p := &providerDoc{Name: q.Provider.Name, Architecture: arch, DefaultArchitecture: first, Created: t, Updated: t}
		if err := q.apply(p); err != nil {
			return nil, nil, err
		}
		vd.Providers = append(vd.Providers, p)
		return d, h.providerJSON(h.baseURL(r, rp), b, vd, p), nil
	})
}

func (h *handler) getProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, name, arch string) {
	target, err := h.apiTarget(r, rp, b.prefix(), auth.Read)
	if err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.loadBox(r.Context(), target, b)
	if err != nil {
		h.fail(w, err)
		return
	}
	var p *providerDoc
	vd := d.version(v)
	if vd != nil {
		p = vd.provider(name, arch)
	}
	if p == nil {
		h.fail(w, fmt.Errorf("%w: %s %s has no %s for %s", artifact.ErrNotFound, b, v, name, arch))
		return
	}
	writeJSON(w, http.StatusOK, h.providerJSON(h.baseURL(r, rp), b, vd, p))
}

// withProvider runs fn on a provider of a version, under change.
func (h *handler) withProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, name, arch string, action auth.Action,
	fn func(target *repo.Repository, d *boxDoc, vd *versionDoc, p *providerDoc) (*boxDoc, any, error)) {
	h.withVersion(w, r, rp, b, v, action, func(target *repo.Repository, d *boxDoc, vd *versionDoc) (*boxDoc, any, error) {
		p := vd.provider(name, arch)
		if p == nil {
			return nil, nil, fmt.Errorf("%w: %s %s has no %s for %s", artifact.ErrNotFound, b, v, name, arch)
		}
		return fn(target, d, vd, p)
	})
}

func (h *handler) updateProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, name, arch string) {
	ctx := r.Context()
	var q providerBody
	if !h.decodeFor(w, r, rp, auth.Deploy, &q) {
		return
	}
	newArch, err := archOf(&q, arch)
	if err == nil && q.Provider.Name != "" && q.Provider.Name != name {
		err = fmt.Errorf("%w: a provider cannot be renamed", httpx.ErrBadRequest)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.withProvider(w, r, rp, b, v, name, arch, auth.Deploy, func(target *repo.Repository, d *boxDoc, vd *versionDoc, p *providerDoc) (*boxDoc, any, error) {
		if newArch != arch {
			if vd.provider(name, newArch) != nil {
				return nil, nil, fmt.Errorf("%w: %s %s already has %s for %s", artifact.ErrExists, b, v, name, newArch)
			}
			if p.Hosted {
				// The box file moves with the architecture.
				a, err := h.svc.Artifacts.Get(ctx, target.ID, b.filePath(v, name, arch))
				if err != nil {
					return nil, nil, err
				}
				if _, err := h.svc.Artifacts.Link(ctx, target.ID, b.filePath(v, name, newArch), a.Digest,
					artifact.PutOptions{ContentType: "application/octet-stream", Package: &artifact.Package{PURL: b.purl(v)}}); err != nil {
					return nil, nil, err
				}
				if err := h.svc.Artifacts.Delete(ctx, target.ID, b.filePath(v, name, arch)); err != nil {
					return nil, nil, err
				}
			}
			p.Architecture = newArch
		}
		if err := q.apply(p); err != nil {
			return nil, nil, err
		}
		p.Updated = now()
		return d, h.providerJSON(h.baseURL(r, rp), b, vd, p), nil
	})
}

func (h *handler) deleteProvider(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, name, arch string) {
	ctx := r.Context()
	h.withProvider(w, r, rp, b, v, name, arch, auth.Delete, func(target *repo.Repository, d *boxDoc, vd *versionDoc, p *providerDoc) (*boxDoc, any, error) {
		out := h.providerJSON(h.baseURL(r, rp), b, vd, p)
		if err := h.svc.Artifacts.Delete(ctx, target.ID, b.filePath(v, name, arch)); err != nil && !errors.Is(err, artifact.ErrNotFound) {
			return nil, nil, err
		}
		vd.Providers = slices.DeleteFunc(vd.Providers, func(x *providerDoc) bool { return x == p })
		h.gateChanged()
		return d, out, nil
	})
}

// uploadToken is what an upload URL carries: vagrant sends the box file to it without credentials, so the URL
// itself grants that upload, for uploadTTL.
type uploadToken struct {
	Repo     int64  `json:"r"`
	Org      string `json:"o"`
	Name     string `json:"n"`
	Version  string `json:"v"`
	Provider string `json:"p"`
	Arch     string `json:"a"`
	Actor    string `json:"u"`
	Expires  int64  `json:"e"`
}

func (h *handler) uploadKey() ([]byte, error) {
	key := h.svc.Repos.Box().DeriveKey("vagrant-upload")
	if key == nil {
		return nil, errors.New("box uploads need a master key (see docs/configuration.md)")
	}
	return key, nil
}

// uploadURL gives where to send a provider's box file.
func (h *handler) uploadURL(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, name, arch string) {
	target, err := h.apiTarget(r, rp, b.filePath(v, name, arch), auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.loadBox(r.Context(), target, b)
	if err == nil && (d.version(v) == nil || d.version(v).provider(name, arch) == nil) {
		err = fmt.Errorf("%w: %s %s has no %s for %s", artifact.ErrNotFound, b, v, name, arch)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	key, err := h.uploadKey()
	if err != nil {
		h.fail(w, err)
		return
	}
	raw, _ := json.Marshal(uploadToken{Repo: rp.ID, Org: b.org, Name: b.name, Version: v, Provider: name, Arch: arch,
		Actor: h.svc.Auth.Actor(r), Expires: time.Now().Add(uploadTTL).Unix()})
	m := hmac.New(sha256.New, key)
	m.Write(raw)
	enc := base64.RawURLEncoding
	tok := enc.EncodeToString(raw) + "." + enc.EncodeToString(m.Sum(nil))
	writeJSON(w, http.StatusOK, map[string]any{"upload_path": h.baseURL(r, rp) + "/upload/" + tok})
}

func (h *handler) openUploadToken(s string, rp *repo.Repository) (*uploadToken, error) {
	key, err := h.uploadKey()
	if err != nil {
		return nil, err
	}
	invalid := fmt.Errorf("%w: invalid upload URL", auth.ErrUnauthenticated)
	payload, sig, ok := strings.Cut(s, ".")
	enc := base64.RawURLEncoding
	raw, err1 := enc.DecodeString(payload)
	got, err2 := enc.DecodeString(sig)
	if !ok || err1 != nil || err2 != nil {
		return nil, invalid
	}
	m := hmac.New(sha256.New, key)
	m.Write(raw)
	var t uploadToken
	if !hmac.Equal(got, m.Sum(nil)) || json.Unmarshal(raw, &t) != nil || t.Repo != rp.ID {
		return nil, invalid
	}
	if time.Now().Unix() > t.Expires {
		return nil, fmt.Errorf("%w: the upload URL has expired", auth.ErrUnauthenticated)
	}
	return &t, nil
}

// upload stores a box file sent to an upload URL, and records its SHA-256 as the provider's checksum. A released
// version's box file is immutable unless local.allowOverwrite (the same file again succeeds).
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, tok string) {
	ctx := r.Context()
	t, err := h.openUploadToken(tok, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	b := newBox(t.Org, t.Name)
	p := b.filePath(t.Version, t.Provider, t.Arch)
	u, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer u.Discard(ctx)
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		d, err := h.loadBox(ctx, target, b)
		if err != nil {
			return err
		}
		vd := d.version(t.Version)
		var pd *providerDoc
		if vd != nil {
			pd = vd.provider(t.Provider, t.Arch)
		}
		if pd == nil {
			return fmt.Errorf("%w: %s %s has no %s for %s", artifact.ErrNotFound, b, t.Version, t.Provider, t.Arch)
		}
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		overwrite := target.Local.CanOverwrite(p) || vd.Status != "active"
		switch {
		case err == nil && old.Digest == u.Digest:
		case err == nil && !overwrite:
			return fmt.Errorf("%w: %s %s is released with another %s box", artifact.ErrExists, b, t.Version, t.Provider)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		default:
			a, err := h.svc.Artifacts.Put(ctx, target.ID, p, u, artifact.PutOptions{ContentType: "application/octet-stream",
				Overwrite: overwrite, Package: &artifact.Package{PURL: b.purl(t.Version)}, UploadedBy: t.Actor})
			if err != nil {
				return err
			}
			h.svc.Log.Info("box uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
			h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size, "actor": t.Actor})
		}
		pd.Hosted, pd.URL = true, ""
		pd.Checksum, pd.ChecksumType = strings.TrimPrefix(u.Digest, "sha256:"), "sha256"
		pd.Updated, d.Updated = now(), now()
		return h.saveBox(ctx, target, b, d)
	}, Name, "box", target.Name, b.String())
	if err != nil {
		h.fail(w, err)
		return
	}
	h.gateChanged()
	w.WriteHeader(http.StatusOK)
}
