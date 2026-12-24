// SPDX-License-Identifier: Apache-2.0

package chef

import (
	"cmp"
	"encoding/json"
	"fmt"
	"maps"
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
	// defaultItems and maxItems bound a page of cookbooks, as the Supermarket does.
	defaultItems = 10
	maxItems     = 100
)

// release is a cookbook version as this server knows it: stored (local, or a remote's cached tarball) or listed by
// a remote's upstream.
type release struct {
	Version      string
	Dependencies map[string]string
	// Meta is the stored tarball's metadata; nil for a remote version not fetched yet.
	Meta    *meta
	SHA256  string
	Size    int64
	Created time.Time
}

// newestFirst orders releases newest version first.
func newestFirst(rs []release) {
	slices.SortStableFunc(rs, func(a, b release) int {
		c, _ := vuln.SemVer(b.Version, a.Version) // canonical Chef versions are semantic versions
		return c
	})
}

// storedRelease describes a stored tarball.
func storedRelease(a *artifact.Artifact, version string) release {
	var m meta
	_ = json.Unmarshal(a.Metadata, &m)
	return release{Version: version, Dependencies: m.Dependencies, Meta: &m,
		SHA256: strings.TrimPrefix(a.Digest, "sha256:"), Size: a.Size, Created: a.CreatedAt.UTC()}
}

// readableFn returns whether the caller may read a version's tarball in every repository of chain.
func (h *handler) readableFn(r *http.Request, chain []*repo.Repository) func(name, version string) bool {
	return func(name, version string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, archivePath(name, version), auth.Read) != nil {
				return false
			}
		}
		return true
	}
}

// chainOf extends the chain of repositories whose path permissions apply, with rp unless the caller reads all of it.
func (h *handler) chainOf(r *http.Request, rp *repo.Repository, chain []*repo.Repository) []*repo.Repository {
	if h.readsEverything(r, rp) {
		return chain
	}
	return append(slices.Clip(chain), rp)
}

// releases gathers a cookbook's versions in rp that the caller may read. Through a virtual repository a version is
// listed once, local members first; remote versions of a cookbook a local member hosts are left out, whatever the
// caller may read (dependency confusion).
func (h *handler) releases(r *http.Request, rp *repo.Repository, name string, depth int, chain []*repo.Repository, localOnly bool) ([]release, error) {
	ctx := r.Context()
	chain = h.chainOf(r, rp, chain)
	readable := h.readableFn(r, chain)
	var out []release
	switch rp.Kind {
	case repo.Local:
		stored, err := h.stored(r, rp, name)
		if err != nil {
			return nil, err
		}
		for _, v := range slices.Sorted(maps.Keys(stored)) {
			if readable(name, v) {
				out = append(out, storedRelease(stored[v], v))
			}
		}
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, name) {
			return nil, nil // a virtual repository above hosts the cookbook locally, or the remote leaves it out
		}
		u, err := h.remoteUniverse(ctx, rp)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		versions := u.Cookbooks[name]
		if len(versions) == 0 {
			return nil, nil
		}
		stored, err := h.stored(r, rp, name)
		if err != nil {
			return nil, err
		}
		for _, v := range slices.Sorted(maps.Keys(versions)) {
			if !readable(name, v) {
				continue
			}
			if a := stored[v]; a != nil {
				out = append(out, storedRelease(a, v))
			} else {
				out = append(out, release{Version: v, Dependencies: versions[v].Dependencies})
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		members := h.members(r, rp)
		seen := map[string]bool{}
		for _, local := range []bool{true, false} {
			for _, m := range members {
				if (m.Kind == repo.Remote) == local {
					continue
				}
				rs, err := h.releases(r, m, name, depth+1, chain, localOnly)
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

// stored returns a cookbook's stored tarballs in rp, by version.
func (h *handler) stored(r *http.Request, rp *repo.Repository, name string) (map[string]*artifact.Artifact, error) {
	page, err := h.listAll(r.Context(), rp.ID, name+"/")
	if err != nil {
		return nil, err
	}
	out := map[string]*artifact.Artifact{}
	for _, a := range page {
		if n, v, ok := parseArchivePath(a.Path); ok && n == name {
			out[v] = a
		}
	}
	return out, nil
}

// releasesOf returns a cookbook's versions as the caller sees them in rp, newest first; none is a 404, as the
// Supermarket answers for a cookbook it does not have.
func (h *handler) releasesOf(r *http.Request, rp *repo.Repository, name string) ([]release, error) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		return nil, err
	}
	rs, err := h.releases(r, rp, name, 0, nil, false)
	if err != nil {
		return nil, err
	}
	if len(rs) == 0 {
		return nil, fmt.Errorf("%w: cookbook %s", artifact.ErrNotFound, name)
	}
	newestFirst(rs)
	return rs, nil
}

// pick finds a version among releases (newest first): the newest for "latest".
func pick(rs []release, name, version string, latest bool) (release, error) {
	if latest {
		return rs[0], nil
	}
	for _, rel := range rs {
		if rel.Version == version {
			return rel, nil
		}
	}
	return release{}, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, name, version)
}

// apiURL is the repository's Supermarket API URL, which the API's links are made from.
func (h *handler) apiURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/chef/" + url.PathEscape(rp.Name) + "/api/v1"
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

func orEmpty(m map[string]string) map[string]string {
	if m == nil {
		return map[string]string{}
	}
	return m
}

// cookbook serves a cookbook as the Supermarket describes it: its versions, newest first, and latest_version, which
// knife supermarket download follows and Berkshelf reads the version of.
func (h *handler) cookbook(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	rs, err := h.releasesOf(r, rp, name)
	if err != nil {
		h.fail(w, err)
		return
	}
	base := h.apiURL(r, rp) + "/cookbooks/" + name
	m := describedBy(rs)
	versions := []string{}
	created, updated := time.Time{}, time.Time{}
	for _, rel := range rs {
		versions = append(versions, base+"/versions/"+rel.Version)
		if !rel.Created.IsZero() && (created.IsZero() || rel.Created.Before(created)) {
			created = rel.Created
		}
		if rel.Created.After(updated) {
			updated = rel.Created
		}
	}
	category := cmp.Or(m.Category, "Other")
	writeJSON(w, http.StatusOK, map[string]any{
		"name": name, "maintainer": m.Maintainer, "description": m.Description, "category": category,
		"latest_version": versions[0], "external_url": m.SourceURL, "source_url": m.SourceURL, "issues_url": m.IssuesURL,
		"average_rating": nil, "created_at": stamp(created), "updated_at": stamp(updated), "up_for_adoption": nil,
		"deprecated": false, "versions": versions,
		"metrics": map[string]any{"downloads": map[string]any{"total": 0, "versions": map[string]int{}}, "followers": 0, "collaborators": 0},
	})
}

// describedBy is the metadata of the newest stored version among releases (newest first), which describes the
// cookbook; empty if none is stored.
func describedBy(rs []release) meta {
	for _, rel := range rs {
		if rel.Meta != nil {
			return *rel.Meta
		}
	}
	return meta{}
}

// version serves a cookbook version as the Supermarket describes it: the file URL Berkshelf and knife download,
// and, beyond the Supermarket's fields, its tarball's SHA-256, which a remote repository whose upstream is this
// server checks.
func (h *handler) version(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string, latest bool) {
	rs, err := h.releasesOf(r, rp, name)
	if err == nil && !latest {
		err = h.svc.Auth.Authorize(r, rp, archivePath(name, version), auth.Read)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	rel, err := pick(rs, name, version, latest)
	if err != nil {
		h.fail(w, err)
		return
	}
	base := h.apiURL(r, rp) + "/cookbooks/" + name
	var m meta
	if rel.Meta != nil {
		m = *rel.Meta
	}
	body := map[string]any{
		"license": m.License, "tarball_file_size": rel.Size, "version": rel.Version, "average_rating": nil,
		"cookbook": base, "file": base + "/versions/" + rel.Version + "/download",
		"dependencies": orEmpty(rel.Dependencies), "platforms": orEmpty(m.Platforms), "supports": orEmpty(m.Platforms),
		"published_at": stamp(rel.Created), "quality_metrics": []any{},
	}
	if rel.SHA256 != "" {
		body["tarball_sha256"] = rel.SHA256
	}
	writeJSON(w, http.StatusOK, body)
}

// universeEntry is a version as /universe lists it.
type universeEntry struct {
	LocationType string            `json:"location_type"`
	LocationPath string            `json:"location_path"`
	DownloadURL  string            `json:"download_url"`
	Dependencies map[string]string `json:"dependencies"`
}

// serveUniverse serves every cookbook version the caller may read, as Berkshelf resolves dependencies from it. A
// repository with no cookbook answers {}, as the Supermarket would.
func (h *handler) serveUniverse(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	all := map[string]map[string]release{}
	if err := h.catalog(r, rp, 0, nil, nil, all); err != nil {
		h.fail(w, err)
		return
	}
	api := h.apiURL(r, rp)
	out := make(map[string]map[string]universeEntry, len(all))
	for name, versions := range all {
		e := make(map[string]universeEntry, len(versions))
		for v, rel := range versions {
			e[v] = universeEntry{LocationType: "opscode", LocationPath: api,
				DownloadURL: api + "/cookbooks/" + name + "/versions/" + v + "/download", Dependencies: orEmpty(rel.Dependencies)}
		}
		out[name] = e
	}
	writeJSON(w, http.StatusOK, out)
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

// list serves a page of cookbooks by name (start, items), as knife supermarket list reads them, or with a query,
// the cookbooks whose name, description or maintainer contains it, as knife supermarket search reads them. Nothing
// found is an empty page, as the Supermarket answers.
func (h *handler) list(w http.ResponseWriter, r *http.Request, rp *repo.Repository, query string) {
	q := r.URL.Query()
	items, err := pageParam(q, "items", defaultItems, maxItems)
	if err == nil && items == 0 {
		items = defaultItems
	}
	var start int
	if err == nil {
		start, err = pageParam(q, "start", 0, 1<<30)
	}
	if err == nil {
		err = h.svc.Auth.Authorize(r, rp, "", auth.Read)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	all := map[string]map[string]release{}
	if err := h.catalog(r, rp, 0, nil, nil, all); err != nil {
		h.fail(w, err)
		return
	}
	query = strings.ToLower(strings.TrimSpace(query))
	type entry struct {
		Name        string `json:"cookbook_name"`
		Maintainer  string `json:"cookbook_maintainer"`
		Description string `json:"cookbook_description"`
		URL         string `json:"cookbook"`
	}
	var found []entry
	for _, name := range slices.Sorted(maps.Keys(all)) {
		rs := slices.Collect(maps.Values(all[name]))
		newestFirst(rs)
		m := describedBy(rs)
		if query != "" && !strings.Contains(name, query) && !strings.Contains(strings.ToLower(m.Description), query) &&
			!strings.Contains(strings.ToLower(m.Maintainer), query) {
			continue
		}
		found = append(found, entry{Name: name, Maintainer: m.Maintainer, Description: m.Description,
			URL: h.apiURL(r, rp) + "/cookbooks/" + name})
	}
	page := found[min(start, len(found)):min(start+items, len(found))]
	if page == nil {
		page = []entry{}
	}
	writeJSON(w, http.StatusOK, map[string]any{"start": start, "total": len(found), "items": page})
}
