// SPDX-License-Identifier: Apache-2.0

package puppet

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

const (
	// defaultPage and maxPage bound a page of releases, as the Forge does.
	defaultPage = 20
	maxPage     = 100
)

// release is a module release as this server knows it: stored (local, or a remote's cached file) or listed by a
// remote's upstream.
type release struct {
	Version string `json:"version"`
	// Metadata is the release's metadata.json.
	Metadata json.RawMessage `json:"metadata"`
	SHA256   string          `json:"sha256"`
	MD5      string          `json:"md5,omitempty"`
	Size     int64           `json:"size"`
	Created  time.Time       `json:"created_at"`
	// FileURL is where a remote's upstream serves the file.
	FileURL string `json:"file_url,omitempty"`
	// Deprecated is when the upstream deprecated the module, if it did.
	Deprecated string `json:"deprecated_at,omitempty"`
}

// sortReleases orders releases newest version first.
func sortReleases(rs []release) {
	slices.SortStableFunc(rs, func(a, b release) int {
		c, _ := vuln.SemVer(b.Version, a.Version) // module versions are semantic versions
		return c
	})
}

// collect gathers a module's releases in rp. Through a virtual repository a release is listed once, local members
// first; remote releases of a module a local member hosts are left out, whatever the caller may read (dependency
// confusion). Releases whose files the caller may not read are left out.
func (h *handler) collect(r *http.Request, rp *repo.Repository, m mod, depth int, chain []*repo.Repository, localOnly bool) ([]release, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(v string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, m.archivePath(v), auth.Read) != nil {
				return false
			}
		}
		return true
	}
	var out []release
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, m.owner+"/"+m.name+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			mm, v, ok := parseSlug(strings.TrimSuffix(strings.TrimPrefix(a.Path, m.owner+"/"+m.name+"/"), ".tar.gz"))
			if ok && mm == m && strings.HasSuffix(a.Path, ".tar.gz") && readable(v) {
				out = append(out, localRelease(a, v))
			}
		}
	case repo.Remote:
		if localOnly {
			return nil, nil // a virtual repository above hosts the module locally
		}
		rs, err := h.remoteReleases(ctx, rp, m)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, rel := range rs {
			if readable(rel.Version) {
				out = append(out, rel)
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), m, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		members := h.members(r, rp)
		seen := map[string]bool{}
		for _, local := range []bool{true, false} {
			for _, x := range members {
				if (x.Kind == repo.Remote) == local {
					continue
				}
				rs, err := h.collect(r, x, m, depth+1, chain, localOnly)
				if err != nil {
					return nil, err
				}
				for _, rel := range rs {
					if !seen[rel.Version] {
						seen[rel.Version] = true
						out = append(out, rel)
					}
				}
			}
		}
	}
	return out, nil
}

// localRelease describes a stored release file.
func localRelease(a *artifact.Artifact, version string) release {
	var mt meta
	_ = json.Unmarshal(a.Metadata, &mt)
	return release{Version: version, Metadata: mt.Metadata, SHA256: strings.TrimPrefix(a.Digest, "sha256:"), MD5: mt.MD5,
		Size: a.Size, Created: a.CreatedAt.UTC()}
}

// releasesOf returns a module's releases as the caller sees them in rp, newest first; none is a 404.
func (h *handler) releasesOf(r *http.Request, rp *repo.Repository, m mod) ([]release, error) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		return nil, err
	}
	rs, err := h.collect(r, rp, m, 0, nil, false)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, fmt.Errorf("%w: module %s", artifact.ErrNotFound, m)
	}
	sortReleases(rs)
	return rs, nil
}

// stamp formats a time as the Forge does.
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02 15:04:05 -0700") }

func owner(m mod) map[string]any {
	return map[string]any{"uri": "/v3/users/" + m.owner, "slug": m.owner, "username": m.owner, "gravatar_id": nil}
}

// deprecatedAt is a module's deprecation as releases give it: the upstream's, or none.
func deprecatedAt(rs []release) any {
	for _, rel := range rs {
		if rel.Deprecated != "" {
			return rel.Deprecated
		}
	}
	return nil
}

func moduleRef(m mod, rs []release) map[string]any {
	return map[string]any{"uri": "/v3/modules/" + m.String(), "slug": m.String(), "name": m.name, "owner": owner(m),
		"deprecated_at": deprecatedAt(rs)}
}

// releaseBody is a release in the Forge's form. Its URIs are paths that clients append to the repository URL.
func releaseBody(m mod, rel release, rs []release) map[string]any {
	md := rel.Metadata
	if len(md) == 0 {
		md = json.RawMessage("{}")
	}
	var md5 any
	if rel.MD5 != "" {
		md5 = rel.MD5
	}
	return map[string]any{
		"uri": "/v3/releases/" + m.slug(rel.Version), "slug": m.slug(rel.Version), "module": moduleRef(m, rs),
		"version": rel.Version, "metadata": md, "tags": []string{}, "supported": false, "pdk": false,
		"validation_score": nil, "file_uri": "/v3/files/" + m.filename(rel.Version), "file_size": rel.Size,
		"file_md5": md5, "file_sha256": rel.SHA256, "downloads": 0, "readme": nil, "changelog": nil, "license": nil,
		"reference": nil, "tasks": []any{}, "plans": []any{}, "created_at": stamp(rel.Created),
		"updated_at": stamp(rel.Created), "deleted_at": nil, "deleted_for": nil,
	}
}

func pageParam(q url.Values, name string, def, maxv int) (int, error) {
	s := q.Get(name)
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 0 {
		return 0, fmt.Errorf("%w: invalid %s", httpx.ErrBadRequest, name)
	}
	return min(n, maxv), nil
}

// listReleases serves a page of a module's releases, newest first, with the links puppet module install follows.
// Other filters and sort orders are not served: the releases of one module, by version, are what clients ask for.
func (h *handler) listReleases(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	q := r.URL.Query()
	m, ok := parseModule(q.Get("module"))
	if !ok {
		h.fail(w, fmt.Errorf("%w: give the module as module=<owner>-<name>", httpx.ErrBadRequest))
		return
	}
	limit, err := pageParam(q, "limit", defaultPage, maxPage)
	if err == nil && limit == 0 {
		limit = defaultPage
	}
	var offset int
	if err == nil {
		offset, err = pageParam(q, "offset", 0, 1<<20)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	// A module with no release is an empty page, as the Forge answers: puppet fails on any other status.
	rs, err := h.releasesOf(r, rp, m)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		h.fail(w, err)
		return
	}
	offset = min(offset, len(rs))
	link := func(off int) string {
		return fmt.Sprintf("/v3/releases?module=%s&limit=%d&offset=%d", m, limit, off)
	}
	pg := map[string]any{"limit": limit, "offset": offset, "first": link(0), "previous": nil, "current": link(offset),
		"next": nil, "total": len(rs)}
	if offset > 0 {
		pg["previous"] = link(max(0, offset-limit))
	}
	if offset+limit < len(rs) {
		pg["next"] = link(offset + limit)
	}
	results := []map[string]any{}
	for _, rel := range rs[offset:min(len(rs), offset+limit)] {
		results = append(results, releaseBody(m, rel, rs))
	}
	writeJSON(w, http.StatusOK, map[string]any{"pagination": pg, "results": results})
}

// release serves one release.
func (h *handler) release(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod, v string) {
	if err := h.svc.Auth.Authorize(r, rp, m.archivePath(v), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	rs, err := h.releasesOf(r, rp, m)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, rel := range rs {
		if rel.Version == v {
			writeJSON(w, http.StatusOK, releaseBody(m, rel, rs))
			return
		}
	}
	h.fail(w, fmt.Errorf("%w: release %s", artifact.ErrNotFound, m.slug(v)))
}

// module serves a module: its newest release, as r10k reads it for a module pinned to :latest, and its releases.
func (h *handler) module(w http.ResponseWriter, r *http.Request, rp *repo.Repository, m mod) {
	rs, err := h.releasesOf(r, rp, m)
	if err != nil {
		h.fail(w, err)
		return
	}
	current := rs[0]
	var md struct {
		ProjectPage string `json:"project_page"`
		IssuesURL   string `json:"issues_url"`
	}
	_ = json.Unmarshal(current.Metadata, &md)
	created, updated := current.Created, current.Created
	list := []map[string]any{}
	for _, rel := range rs {
		if rel.Created.Before(created) {
			created = rel.Created
		}
		if rel.Created.After(updated) {
			updated = rel.Created
		}
		list = append(list, map[string]any{"uri": "/v3/releases/" + m.slug(rel.Version), "slug": m.slug(rel.Version),
			"version": rel.Version, "supported": false, "created_at": stamp(rel.Created), "deleted_at": nil,
			"file_uri": "/v3/files/" + m.filename(rel.Version), "file_size": rel.Size})
	}
	body := moduleRef(m, rs)
	for k, v := range map[string]any{"created_at": stamp(created), "updated_at": stamp(updated), "downloads": 0,
		"supported": false, "endorsement": nil, "module_group": "base", "premium": false, "superseded_by": nil,
		"deprecated_for": nil, "homepage_url": md.ProjectPage, "issues_url": md.IssuesURL,
		"current_release": releaseBody(m, current, rs), "releases": list} {
		body[k] = v
	}
	writeJSON(w, http.StatusOK, body)
}
