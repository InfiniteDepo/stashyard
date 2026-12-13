// SPDX-License-Identifier: Apache-2.0

package vagrant

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"

	gem "github.com/aquasecurity/go-gem-version"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// listedVersion is a released version as box metadata lists it.
type listedVersion struct {
	Version     string           `json:"version"`
	Description string           `json:"description"`
	Providers   []listedProvider `json:"providers"`
}

type listedProvider struct {
	Name                string `json:"name"`
	Architecture        string `json:"architecture"`
	DefaultArchitecture bool   `json:"default_architecture"`
	Checksum            string `json:"checksum"`
	ChecksumType        string `json:"checksum_type"`
	// URL is where a provider's box file is elsewhere (a local provider's own URL, a remote's upstream URL);
	// empty for a box file stored here.
	URL string `json:"url,omitempty"`
	// Proxied marks a remote's provider: this server fetches and serves its box file.
	Proxied bool `json:"proxied,omitempty"`
}

// compareVersions orders box versions as vagrant does, with Gem::Version.
var compareVersions = vuln.Wrap(gem.NewVersion, func(a, b gem.Version) int { return a.Compare(b) })

// sortVersions orders versions highest first.
func sortVersions[T any](vs []T, version func(T) string) {
	slices.SortStableFunc(vs, func(a, b T) int {
		c, _ := compareVersions(version(b), version(a))
		return c
	})
}

// maxBoxFiles bounds the box files of one box that metadata lists.
const maxBoxFiles = 10000

// localVersions lists a local box's released versions and the providers it can serve: box files stored here
// (stored holds their paths), or elsewhere at a URL.
func localVersions(b box, d *boxDoc, stored map[string]bool) []listedVersion {
	var out []listedVersion
	for _, v := range d.Versions {
		if v.Status != "active" {
			continue
		}
		lv := listedVersion{Version: v.Version, Description: v.Description}
		for _, p := range v.Providers {
			if (p.Hosted && !stored[b.filePath(v.Version, p.Name, p.Architecture)]) || (!p.Hosted && p.URL == "") {
				continue // never uploaded, or deleted by cleanup
			}
			lv.Providers = append(lv.Providers, listedProvider{Name: p.Name, Architecture: p.Architecture,
				DefaultArchitecture: p.DefaultArchitecture, Checksum: p.Checksum, ChecksumType: p.ChecksumType, URL: p.URL})
		}
		if len(lv.Providers) > 0 {
			out = append(out, lv)
		}
	}
	return out
}

// collect gathers a box's released versions in rp, with its description. Through a virtual repository a version
// is listed once, local members first; a remote's versions of a box a local member hosts are left out, whatever the
// caller may read (dependency confusion). Members whose box folder the caller may not read are skipped.
func (h *handler) collect(r *http.Request, rp *repo.Repository, b box, depth int, localOnly bool) ([]listedVersion, string, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		d, err := h.loadBox(ctx, rp, b)
		if isNotFound(err) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		files, err := h.svc.Artifacts.Paths(ctx, rp.ID, b.prefix(), maxBoxFiles)
		if err != nil {
			return nil, "", err
		}
		stored := make(map[string]bool, len(files))
		for _, f := range files {
			stored[f.Path] = true
		}
		return localVersions(b, d, stored), nonEmpty(d.Description, d.ShortDescription), nil
	case repo.Remote:
		if localOnly {
			return nil, "", nil
		}
		m, err := h.remoteMetadata(ctx, rp, b)
		if isNotFound(err) {
			return nil, "", nil
		}
		if err != nil {
			return nil, "", err
		}
		return m.Versions, m.Description, nil
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, "", nil
		}
		members := h.allMembers(ctx, rp)
		if !localOnly {
			hosted, err := h.hosts(ctx, members, b, depth+1)
			if err != nil {
				return nil, "", err
			}
			localOnly = hosted
		}
		var out []listedVersion
		var desc string
		seen := map[string]bool{}
		for _, local := range []bool{true, false} {
			for _, m := range members {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, b.prefix(), auth.Read) != nil {
					continue
				}
				vs, d, err := h.collect(r, m, b, depth+1, localOnly)
				if err != nil {
					return nil, "", err
				}
				if desc == "" {
					desc = d
				}
				for _, v := range vs {
					if !seen[v.Version] {
						seen[v.Version] = true
						out = append(out, v)
					}
				}
			}
		}
		return out, desc, nil
	}
	return nil, "", fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// hosts reports whether a local repository among members (or nested in virtual members) holds the box, whatever
// the caller may read: a remote's versions of it then stay hidden.
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, b box, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			_, err := h.svc.Artifacts.Get(ctx, m.ID, b.docPath())
			if err == nil {
				return true, nil
			}
			if !errors.Is(err, artifact.ErrNotFound) {
				return false, err
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), b, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// metadata serves a box's metadata, as vagrant box add reads it: its released versions, each provider's box file
// at this repository (or a local provider's own URL), highest version first.
func (h *handler) metadata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box) {
	if err := h.authorizeAll(r, []*repo.Repository{rp}, b.prefix(), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	vs, desc, err := h.collect(r, rp, b, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(vs) == 0 {
		h.fail(w, fmt.Errorf("%w: box %s", artifact.ErrNotFound, b))
		return
	}
	sortVersions(vs, func(v listedVersion) string { return v.Version })
	base := h.baseURL(r, rp)
	versions := make([]map[string]any, 0, len(vs))
	for _, v := range vs {
		ps := make([]map[string]any, 0, len(v.Providers))
		for _, p := range v.Providers {
			u := p.URL
			if u == "" || p.Proxied {
				u = base + "/boxes/" + b.filePath(v.Version, p.Name, p.Architecture)
			}
			ps = append(ps, map[string]any{"name": p.Name, "url": u, "checksum": p.Checksum,
				"checksum_type": nonEmpty(p.ChecksumType, "none"), "architecture": p.Architecture,
				"default_architecture": p.DefaultArchitecture})
		}
		versions = append(versions, map[string]any{"version": v.Version, "status": "active",
			"description_markdown": v.Description, "providers": ps})
	}
	writeJSON(w, http.StatusOK, map[string]any{"name": b.String(), "description": desc, "versions": versions})
}

// resolve finds a box file in rp: stored, cached, or (for a remote) fetched. Through a virtual repository, a remote
// member never serves a box a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, b box, v, prov, arch string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := b.filePath(v, prov, arch)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteBox(ctx, rp, b, v, prov, arch)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		members := h.allMembers(ctx, rp)
		if !localOnly {
			hosted, err := h.hosts(ctx, members, b, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, m := range members {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, b, v, prov, arch, depth+1, localOnly)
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

// download serves a box file, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, b box, v, prov, arch string) {
	if err := h.authorizeAll(r, []*repo.Repository{rp}, b.filePath(v, prov, arch), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, b, v, prov, arch, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}
