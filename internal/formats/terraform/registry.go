// SPDX-License-Identifier: Apache-2.0

package terraform

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// moduleAPI serves the module registry protocol: <repo>__<ns>/<name>/<system>/versions and
// .../<version>/download.
func (h *handler) moduleAPI(w http.ResponseWriter, r *http.Request, segs []string) {
	if len(segs) < 4 {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	repoName, ns, ok := strings.Cut(segs[0], repoSep)
	m := module{strings.ToLower(ns), strings.ToLower(segs[1]), strings.ToLower(segs[2])} // registry names are case-insensitive
	if !ok || !m.valid() {
		h.fail(w, fmt.Errorf("%w: a module address is <host>/<repository>%s<namespace>/<name>/<system>", httpx.ErrNotFound, repoSep))
		return
	}
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	switch {
	case len(segs) == 4 && segs[3] == "versions":
		vs, err := h.moduleVersions(r, rp, m, 0, false, nil)
		if err != nil {
			h.fail(w, err)
			return
		}
		if len(vs) == 0 {
			h.fail(w, fmt.Errorf("%w: module %s", httpx.ErrNotFound, m.path()))
			return
		}
		list := make([]map[string]string, 0, len(vs))
		for _, v := range vs {
			list = append(list, map[string]string{"version": v})
		}
		httpx.JSON(w, http.StatusOK, map[string]any{"modules": []any{map[string]any{"versions": list}}})
	case len(segs) == 5 && segs[4] == "download" && versionRE.MatchString(segs[3]):
		ext, subdir, err := h.moduleLocation(r, rp, m, segs[3], 0, false, nil)
		if err != nil {
			h.fail(w, err)
			return
		}
		get := "/" + Name + "/" + rp.Name + "/modules/" + m.path() + "/" + segs[3] + ext
		if subdir != "" {
			get += "//" + subdir
		}
		w.Header().Set("X-Terraform-Get", get)
		w.WriteHeader(http.StatusNoContent)
	default:
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
	}
}

// moduleVersions returns rp's versions of a module the caller may read. chain holds the repositories above rp.
// Through a virtual repository, remote versions of a module a local member hosts are left out, whatever the
// caller may read.
func (h *handler) moduleVersions(r *http.Request, rp *repo.Repository, m module, depth int, localOnly bool, chain []*repo.Repository) ([]string, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	prefix := "modules/" + m.path() + "/"
	var out []string
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, prefix)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if v, _, ok := moduleFile(strings.TrimPrefix(a.Path, prefix)); ok && h.readable(r, chain, a.Path) {
				out = append(out, v)
			}
		}
	case repo.Remote:
		vs, err := h.remoteModuleVersions(ctx, rp, m)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			if h.readable(r, chain, prefix+v+".tar.gz") {
				out = append(out, v)
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), prefix, depth+1)
		if err != nil {
			return nil, err
		}
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			vs, err := h.moduleVersions(r, mem, m, depth+1, localOnly || hosted, chain)
			if err != nil {
				return nil, err
			}
			for _, v := range vs {
				if !slices.Contains(out, v) {
					out = append(out, v)
				}
			}
		}
	}
	sortVersions(out)
	return out, nil
}

func sortVersions(vs []string) {
	sort.SliceStable(vs, func(i, j int) bool {
		c, ok := vuln.CompareVersions("Go", "v"+strings.TrimPrefix(vs[i], "v"), "v"+strings.TrimPrefix(vs[j], "v"))
		if !ok {
			return vs[i] < vs[j]
		}
		return c < 0
	})
}

// moduleLocation finds a module version in rp and returns its archive's extension and the module's directory in
// it.
func (h *handler) moduleLocation(r *http.Request, rp *repo.Repository, m module, version string, depth int, localOnly bool, chain []*repo.Repository) (ext, subdir string, err error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	prefix := "modules/" + m.path() + "/"
	switch rp.Kind {
	case repo.Local:
		for _, e := range []string{".tar.gz", ".zip"} {
			if _, err := h.svc.Artifacts.Get(ctx, rp.ID, prefix+version+e); err == nil && h.readable(r, chain, prefix+version+e) {
				return e, "", nil
			}
		}
	case repo.Remote:
		if !h.readable(r, chain, prefix+version+".tar.gz") {
			break
		}
		return h.remoteModuleLocation(ctx, rp, m, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), prefix, depth+1)
		if err != nil {
			return "", "", err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			ext, subdir, err := h.moduleLocation(r, mem, m, version, depth+1, localOnly || hosted, chain)
			if err == nil {
				return ext, subdir, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return "", "", firstErr
		}
	}
	return "", "", fmt.Errorf("%w: module %s %s", artifact.ErrNotFound, m.path(), version)
}

// moduleArchive serves a module version's archive, through the vulnerability gate.
func (h *handler) moduleArchive(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m module, version, ext string) {
	p := "modules/" + m.path() + "/" + version + ext
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolveModule(r, rp, m, version, ext, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentTypeOf(ext)
	format.ServeArtifact(w, r, h.svc, rp, a)
}

func (h *handler) resolveModule(r *http.Request, rp *repo.Repository, m module, version, ext string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := "modules/" + m.path() + "/" + version + ext
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		return h.remoteModuleArchive(ctx, rp, m, version, ext)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), "modules/"+m.path()+"/", depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if ((localOnly || hosted) && mem.Kind == repo.Remote) || h.svc.Auth.Authorize(r, mem, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolveModule(r, mem, m, version, ext, depth+1, localOnly || hosted)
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
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
}

// archive is one provider archive of a version, as a mirror lists it.
type archive struct {
	file, os, arch string
	hash           string // zh: hash (the archive's SHA-256)
	protocols      []string
}

// providerArchives returns rp's provider archives the caller may read, by version. Through a virtual repository,
// remote archives of a provider a local member hosts are left out, whatever the caller may read; a remote's
// archives are listed only for the version asked (each takes an upstream request), or none when version is "".
func (h *handler) providerArchives(r *http.Request, rp *repo.Repository, p provider, version string, depth int, localOnly bool, chain []*repo.Repository) (map[string][]archive, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	prefix := "providers/" + p.path() + "/"
	out := map[string][]archive{}
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, prefix)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			var m providerMeta
			file := strings.TrimPrefix(a.Path, prefix)
			if strings.Contains(file, "/") || json.Unmarshal(a.Metadata, &m) != nil || m.Version == "" || !h.readable(r, chain, a.Path) {
				continue
			}
			out[m.Version] = append(out[m.Version], archive{file: file, os: m.OS, arch: m.Arch,
				hash: "zh:" + strings.TrimPrefix(a.Digest, "sha256:"), protocols: m.Protocols})
		}
	case repo.Remote:
		doc, err := h.remoteProviderVersions(ctx, rp, p)
		if err != nil {
			return nil, err
		}
		for _, v := range doc.Versions {
			if !versionRE.MatchString(v.Version) {
				continue
			}
			if version == "" || v.Version != version {
				if version == "" {
					out[v.Version] = nil
				}
				continue
			}
			for _, pl := range v.Platforms {
				d, err := h.remoteProviderDownload(ctx, rp, p, v.Version, pl.OS, pl.Arch)
				if err != nil {
					return nil, err
				}
				if h.readable(r, chain, prefix+d.Filename) {
					out[v.Version] = append(out[v.Version], archive{file: d.Filename, os: pl.OS, arch: pl.Arch, hash: "zh:" + d.Shasum, protocols: v.Protocols})
				}
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), prefix, depth+1)
		if err != nil {
			return nil, err
		}
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			got, err := h.providerArchives(r, mem, p, version, depth+1, localOnly || hosted, chain)
			if err != nil {
				return nil, err
			}
			for v, as := range got {
				if _, seen := out[v]; !seen || (len(out[v]) == 0 && len(as) > 0) {
					out[v] = as
				}
			}
		}
	}
	return out, nil
}

// providerIndex serves a mirror's index.json: the provider's versions.
func (h *handler) providerIndex(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p provider) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	got, err := h.providerArchives(r, rp, p, "", 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(got) == 0 {
		h.fail(w, fmt.Errorf("%w: provider %s", httpx.ErrNotFound, p.path()))
		return
	}
	vs := map[string]any{}
	for v := range got {
		vs[v] = map[string]any{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"versions": vs})
}

// providerVersion serves a mirror's <version>.json: the version's archives by platform, with their hashes.
func (h *handler) providerVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p provider, version string) {
	if !versionRE.MatchString(version) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, version))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	got, err := h.providerArchives(r, rp, p, version, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(got[version]) == 0 {
		h.fail(w, fmt.Errorf("%w: provider %s %s", httpx.ErrNotFound, p.path(), version))
		return
	}
	archives := map[string]any{}
	for _, a := range got[version] {
		archives[a.os+"_"+a.arch] = map[string]any{"url": a.file, "hashes": []string{a.hash}}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"archives": archives})
}

// providerArchive serves a provider archive, through the vulnerability gate.
func (h *handler) providerArchive(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p provider, file string) {
	path := "providers/" + p.path() + "/" + file
	m := providerFileRE.FindStringSubmatch(file)
	if m == nil || m[1] != p.typ || !versionRE.MatchString(m[2]) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, path))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, path, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolveProvider(r, rp, p, file, m[2], m[3], m[4], 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/zip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

func (h *handler) resolveProvider(r *http.Request, rp *repo.Repository, p provider, file, version, osName, arch string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	path := "providers/" + p.path() + "/" + file
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, path)
	case repo.Remote:
		if p.host != upstreamHost(rp) || !allowed(rp.Remote, path) {
			break
		}
		if a, err := h.svc.Artifacts.Get(ctx, rp.ID, path); err == nil {
			return a, nil
		}
		d, err := h.remoteProviderDownload(ctx, rp, p, version, osName, arch)
		if err != nil {
			return nil, err
		}
		if d.Filename != file {
			break
		}
		exp := blobExpect()
		exp.Digest = "sha256:" + strings.ToLower(d.Shasum)
		return h.fetchFile(ctx, rp, path, d.DownloadURL, exp, artifact.PutOptions{ContentType: "application/zip",
			Package: &artifact.Package{PURL: "pkg:terraform/" + p.ns + "/" + p.typ + "@" + version + "?registry=" + p.host + "&os=" + osName + "&arch=" + arch}})
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), "providers/"+p.path()+"/", depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if ((localOnly || hosted) && mem.Kind == repo.Remote) || h.svc.Auth.Authorize(r, mem, path, auth.Read) != nil {
				continue
			}
			a, err := h.resolveProvider(r, mem, p, file, version, osName, arch, depth+1, localOnly || hosted)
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
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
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
