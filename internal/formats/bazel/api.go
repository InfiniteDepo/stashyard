// SPDX-License-Identifier: Apache-2.0

package bazel

import (
	"encoding/json"
	"fmt"
	"net/http"
	"slices"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// registry serves bazel_registry.json. It lists no mirrors, which Bazel would try before the archive URLs this
// server gives, and no module_base_path: no module is a local path.
func (h *handler) registry(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	writeFile(w, r, "application/json", []byte("{\"mirrors\":[]}\n"))
}

// sortVersions orders versions oldest first, as the Bazel Central Registry lists them.
func sortVersions(vs []string) {
	slices.SortStableFunc(vs, func(a, b string) int {
		c, _ := compareVersions(a, b)
		return c
	})
}

// collect gathers a module's metadata in rp. Through a virtual repository a version is listed once, local members
// first, and the other fields are the first member's; remote versions of a module a local member hosts are left
// out, whatever the caller may read (dependency confusion). Versions the caller may not read are left out. found is
// false when no member has the module.
func (h *handler) collect(r *http.Request, rp *repo.Repository, name string, depth int, chain []*repo.Repository, localOnly bool) (registryMeta, bool, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(v string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, versionDir(name, v), auth.Read) != nil {
				return false
			}
		}
		return true
	}
	out := registryMeta{Yanked: map[string]string{}, Other: map[string]json.RawMessage{}}
	switch rp.Kind {
	case repo.Local:
		vs, err := h.localVersions(ctx, rp, name)
		if err != nil || len(vs) == 0 {
			return out, false, err
		}
		for _, v := range vs {
			if readable(v) {
				out.Versions = append(out.Versions, v)
			}
		}
		return out, true, nil
	case repo.Remote:
		if localOnly {
			return out, false, nil // a virtual repository above hosts the module locally
		}
		m, err := h.remoteMeta(ctx, rp, name)
		if isNotFound(err) {
			return out, false, nil
		}
		if err != nil {
			return out, false, err
		}
		out.Other = m.Other
		for _, v := range m.Versions {
			if readable(v) {
				out.Versions = append(out.Versions, v)
				if why, ok := m.Yanked[v]; ok {
					out.Yanked[v] = why
				}
			}
		}
		return out, true, nil
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, false, nil
		}
		if !localOnly {
			hosted, err := h.hosts(r, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return out, false, err
			}
			localOnly = hosted
		}
		found := false
		for _, local := range []bool{true, false} {
			for _, x := range h.members(r, rp) {
				if (x.Kind == repo.Remote) == local {
					continue
				}
				m, ok, err := h.collect(r, x, name, depth+1, chain, localOnly)
				if err != nil {
					return out, false, err
				}
				if !ok {
					continue
				}
				if !found {
					out.Other = m.Other
				}
				found = true
				for _, v := range m.Versions {
					if slices.Contains(out.Versions, v) {
						continue
					}
					out.Versions = append(out.Versions, v)
					if why, ok := m.Yanked[v]; ok {
						out.Yanked[v] = why
					}
				}
			}
		}
		return out, found, nil
	}
	return out, false, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// metadata serves a module's metadata.json.
func (h *handler) metadata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	m, found, err := h.collect(r, rp, name, 0, nil, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if !found || len(m.Versions) == 0 {
		h.fail(w, fmt.Errorf("%w: module %s", artifact.ErrNotFound, name))
		return
	}
	sortVersions(m.Versions)
	doc := map[string]any{}
	for k, v := range m.Other {
		doc[k] = v
	}
	for _, k := range []string{"homepage", "maintainers", "repository"} {
		if _, ok := doc[k]; !ok {
			doc[k] = map[string]any{"homepage": "", "maintainers": []string{}, "repository": []string{}}[k]
		}
	}
	doc["versions"], doc["yanked_versions"] = m.Versions, m.Yanked
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		h.fail(w, err)
		return
	}
	writeFile(w, r, "application/json", append(b, '\n'))
}

// hosts reports whether a local repository among members (or nested in virtual members) hosts any version of a
// module, whatever the caller may read: remote versions of it then stay hidden (dependency confusion).
func (h *handler) hosts(r *http.Request, members []*repo.Repository, name string, depth int) (bool, error) {
	ctx := r.Context()
	for _, x := range members {
		switch x.Kind {
		case repo.Local:
			vs, err := h.localVersions(ctx, x, name)
			if err != nil || len(vs) > 0 {
				return len(vs) > 0, err
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(r, h.allMembers(ctx, x), name, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// resolve finds the local or remote repository that serves a module version through rp. Through a virtual
// repository, local members come first, and a remote member never serves a module a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, version string, depth int, localOnly bool) (*repo.Repository, error) {
	ctx := r.Context()
	notFound := fmt.Errorf("%w: %s@%s", artifact.ErrNotFound, name, version)
	switch rp.Kind {
	case repo.Local:
		if _, err := h.svc.Artifacts.Get(ctx, rp.ID, archivePath(name, version)); err != nil {
			return nil, err
		}
		return rp, nil
	case repo.Remote:
		if localOnly {
			return nil, notFound
		}
		ok, err := h.remoteHas(ctx, rp, name, version)
		if err != nil {
			return nil, err
		}
		if !ok {
			return nil, notFound
		}
		return rp, nil
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, notFound
		}
		if !localOnly {
			hosted, err := h.hosts(r, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, local := range []bool{true, false} {
			for _, x := range h.allMembers(ctx, rp) {
				if (x.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, x, versionDir(name, version), auth.Read) != nil {
					continue
				}
				m, err := h.resolve(r, x, name, version, depth+1, localOnly)
				if err == nil {
					return m, nil
				}
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, notFound
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// version authorizes a read of a module version's files through rp and finds the repository that serves them.
func (h *handler) version(r *http.Request, rp *repo.Repository, name, version string) (*repo.Repository, error) {
	if err := h.svc.Auth.Authorize(r, rp, versionDir(name, version), auth.Read); err != nil {
		return nil, err
	}
	return h.resolve(r, rp, name, version, 0, false)
}

// moduleFile serves a version's MODULE.bazel.
func (h *handler) moduleFile(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	m, err := h.version(r, rp, name, version)
	if err != nil {
		h.fail(w, err)
		return
	}
	var b []byte
	if m.Kind == repo.Local {
		var md meta
		if _, md, err = h.localMeta(r.Context(), m, name, version); err == nil {
			b = []byte(md.ModuleFile)
		}
	} else {
		b, err = h.remoteFile(r.Context(), m, name, version, "MODULE.bazel")
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	writeFile(w, r, "text/plain; charset=utf-8", b)
}

// source serves a version's source.json, its archive URL pointed at rp: a hosted archive, or one a remote caches.
func (h *handler) source(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	m, err := h.version(r, rp, name, version)
	if err != nil {
		h.fail(w, err)
		return
	}
	var doc any
	if m.Kind == repo.Local {
		_, md, err := h.localMeta(r.Context(), m, name, version)
		if err != nil {
			h.fail(w, err)
			return
		}
		s := map[string]string{"url": h.filesURL(r, rp, name, version) + archiveName(name, version), "integrity": md.Integrity}
		if md.StripPrefix != "" {
			s["strip_prefix"] = md.StripPrefix
		}
		doc = s
	} else {
		s, err := h.remoteSource(r.Context(), m, name, version)
		if err != nil {
			h.fail(w, err)
			return
		}
		if _, file, ok := archiveLink(m, s); ok {
			u, _ := json.Marshal(h.filesURL(r, rp, name, version) + file)
			s["url"] = u
			delete(s, "mirror_urls") // the server is the archive's one source
		}
		doc = s
	}
	b, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		h.fail(w, err)
		return
	}
	writeFile(w, r, "application/json", append(b, '\n'))
}

// extra serves a patch or overlay file a remote version's source.json names.
func (h *handler) extra(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version, kind, file string) {
	m, err := h.version(r, rp, name, version)
	if err != nil {
		h.fail(w, err)
		return
	}
	if m.Kind == repo.Local {
		h.fail(w, fmt.Errorf("%w: published modules have no %s", artifact.ErrNotFound, kind))
		return
	}
	a, err := h.remoteExtra(r.Context(), m, name, version, kind, file)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "text/plain; charset=utf-8"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// download serves a source archive, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version, file string) {
	if err := h.svc.Auth.Authorize(r, rp, versionDir(name, version)+file, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	m, err := h.version(r, rp, name, version)
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	if m.Kind == repo.Local {
		if file != archiveName(name, version) {
			h.fail(w, fmt.Errorf("%w: %s", artifact.ErrNotFound, file))
			return
		}
		a, err = h.svc.Artifacts.Get(r.Context(), m.ID, archivePath(name, version))
	} else {
		a, err = h.remoteArchive(r.Context(), m, name, version, file)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}
