// SPDX-License-Identifier: Apache-2.0

package ansible

import (
	"encoding/json"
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
	// defaultPage and maxPage bound a page of versions.
	defaultPage = 100
	maxPage     = 1000
)

// listed is a version as a collection's version list gives it.
type listed struct {
	Version string    `json:"version"`
	Created time.Time `json:"created_at"`
}

// detail is what a version's page gives: its archive's SHA-256 and size, and its dependencies.
type detail struct {
	Version      string            `json:"version"`
	SHA256       string            `json:"sha256"`
	Size         int64             `json:"size"`
	Dependencies map[string]string `json:"dependencies"`
	Created      time.Time         `json:"created_at"`
	DownloadURL  string            `json:"download_url,omitempty"` // a remote's: the upstream's
}

// sortVersions orders versions highest first.
func sortVersions(vs []listed) {
	slices.SortStableFunc(vs, func(a, b listed) int {
		c, _ := vuln.SemVer(b.Version, a.Version) // collection versions are semantic versions
		return c
	})
}

// collect gathers a collection's versions in rp. Through a virtual repository a version is listed once, local
// members first; remote versions of a collection a local member hosts are left out, whatever the caller may read.
// Versions whose archives the caller may not read are left out.
func (h *handler) collect(r *http.Request, rp *repo.Repository, c coll, depth int, chain []*repo.Repository, localOnly bool) ([]listed, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(v string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, c.archivePath(v), auth.Read) != nil {
				return false
			}
		}
		return true
	}
	var out []listed
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, c.ns+"/"+c.name+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			cc, v, ok := parseFilename(strings.TrimPrefix(a.Path, c.ns+"/"+c.name+"/"))
			if ok && cc == c && readable(v) {
				out = append(out, listed{Version: v, Created: a.CreatedAt.UTC()})
			}
		}
	case repo.Remote:
		if localOnly {
			return nil, nil // a virtual repository above hosts the collection locally
		}
		vs, err := h.remoteVersions(ctx, rp, c)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			if readable(v.Version) {
				out = append(out, v)
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), c, depth+1)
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
				vs, err := h.collect(r, m, c, depth+1, chain, localOnly)
				if err != nil {
					return nil, err
				}
				for _, v := range vs {
					if !seen[v.Version] {
						seen[v.Version] = true
						out = append(out, v)
					}
				}
			}
		}
	}
	return out, nil
}

// listVersions returns a collection's versions as the caller sees them in rp, highest first; none is a 404.
func (h *handler) listVersions(r *http.Request, rp *repo.Repository, c coll) ([]listed, error) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		return nil, err
	}
	vs, err := h.collect(r, rp, c, 0, nil, false)
	if err != nil {
		return nil, err
	}
	if len(vs) == 0 {
		return nil, fmt.Errorf("%w: collection %s", artifact.ErrNotFound, c)
	}
	sortVersions(vs)
	return vs, nil
}

// apiPath is the path of the repository's API root, which ansible-galaxy resolves pagination links against.
func (h *handler) apiPath(r *http.Request, rp *repo.Repository) string {
	u, err := url.Parse(h.apiURL(r, rp))
	if err != nil {
		return "/" + Name + "/" + rp.Name + "/api/"
	}
	return u.Path
}

func (h *handler) collectionPath(r *http.Request, rp *repo.Repository, c coll) string {
	return h.apiPath(r, rp) + "v3/collections/" + c.ns + "/" + c.name + "/"
}

func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }

// collection serves a collection: its highest version and where its versions are.
func (h *handler) collection(w http.ResponseWriter, r *http.Request, rp *repo.Repository, c coll) {
	vs, err := h.listVersions(r, rp, c)
	if err != nil {
		h.fail(w, err)
		return
	}
	created, updated := vs[0].Created, vs[0].Created
	for _, v := range vs {
		if v.Created.Before(created) {
			created = v.Created
		}
		if v.Created.After(updated) {
			updated = v.Created
		}
	}
	base := h.collectionPath(r, rp, c)
	writeJSON(w, http.StatusOK, map[string]any{"href": base, "namespace": c.ns, "name": c.name, "deprecated": false,
		"versions_url": base + "versions/", "highest_version": map[string]string{"href": base + "versions/" + vs[0].Version + "/",
			"version": vs[0].Version}, "created_at": stamp(created), "updated_at": stamp(updated)})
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

// versions serves a page of a collection's versions, highest first, with the links ansible-galaxy follows.
func (h *handler) versions(w http.ResponseWriter, r *http.Request, rp *repo.Repository, c coll) {
	vs, err := h.listVersions(r, rp, c)
	if err != nil {
		h.fail(w, err)
		return
	}
	q := r.URL.Query()
	limit, err := pageParam(q, "limit", defaultPage, maxPage)
	if err == nil && limit == 0 {
		limit = defaultPage
	}
	var offset int
	if err == nil {
		offset, err = pageParam(q, "offset", 0, len(vs))
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	base := h.collectionPath(r, rp, c)
	link := func(off int) string { return fmt.Sprintf("%sversions/?limit=%d&offset=%d", base, limit, off) }
	links := map[string]any{"first": link(0), "previous": nil, "next": nil, "last": link(max(0, (len(vs)-1)/limit*limit))}
	if offset > 0 {
		links["previous"] = link(max(0, offset-limit))
	}
	if offset+limit < len(vs) {
		links["next"] = link(offset + limit)
	}
	data := []map[string]any{}
	for _, v := range vs[offset:min(len(vs), offset+limit)] {
		data = append(data, map[string]any{"version": v.Version, "href": base + "versions/" + v.Version + "/",
			"created_at": stamp(v.Created), "updated_at": stamp(v.Created), "marks": []string{}})
	}
	writeJSON(w, http.StatusOK, map[string]any{"meta": map[string]int{"count": len(vs)}, "links": links, "data": data})
}

// version serves a version: where to download it, its SHA-256 and its dependencies.
func (h *handler) version(w http.ResponseWriter, r *http.Request, rp *repo.Repository, c coll, v string) {
	if err := h.svc.Auth.Authorize(r, rp, c.archivePath(v), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	d, err := h.versionDetail(r, rp, c, v, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	base := h.collectionPath(r, rp, c)
	deps := d.Dependencies
	if deps == nil {
		deps = map[string]string{}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"version": v, "href": base + "versions/" + v + "/", "name": c.name,
		"namespace":    map[string]string{"name": c.ns},
		"collection":   map[string]string{"name": c.name, "href": base},
		"download_url": h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/download/" + c.filename(v),
		"artifact":     map[string]any{"filename": c.filename(v), "sha256": d.SHA256, "size": d.Size},
		"metadata":     map[string]any{"dependencies": deps},
		"signatures":   []any{}, "marks": []string{},
		"created_at": stamp(d.Created), "updated_at": stamp(d.Created),
	})
}

// versionDetail finds a version in rp: stored, or on a remote's upstream. Through a virtual repository, a remote
// member never answers for a collection a local member hosts.
func (h *handler) versionDetail(r *http.Request, rp *repo.Repository, c coll, v string, depth int, localOnly bool) (*detail, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, c.archivePath(v))
		if err != nil {
			return nil, err
		}
		var m meta
		_ = json.Unmarshal(a.Metadata, &m)
		return &detail{Version: v, SHA256: strings.TrimPrefix(a.Digest, "sha256:"), Size: a.Size,
			Dependencies: m.Dependencies, Created: a.CreatedAt}, nil
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, c.archivePath(v))
		}
		return h.remoteDetail(ctx, rp, c, v)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), c, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, local := range []bool{true, false} {
			for _, m := range h.allMembers(ctx, rp) {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, c.archivePath(v), auth.Read) != nil {
					continue
				}
				d, err := h.versionDetail(r, m, c, v, depth+1, localOnly)
				if err == nil {
					return d, nil
				}
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, c, v)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}
