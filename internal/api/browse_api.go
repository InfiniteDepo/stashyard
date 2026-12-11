// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxTreeEntries bounds one folder listing.
const maxTreeEntries = 1000

// maxCheckedPaths bounds how many paths a folder listing reads for a caller whose grants are path-limited.
const maxCheckedPaths = 100000

func (a *api) registerBrowse(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/repositories/{name}/tree", a.tree)
	mux.HandleFunc("GET /api/v1/repositories/{name}/artifact", a.artifactDetail)
	mux.HandleFunc("GET /api/v1/search", a.search)
}

type treeList struct {
	Path    string               `json:"path"`
	Entries []artifact.TreeEntry `json:"entries"`
	// Truncated means the folder holds more than the listing shows.
	Truncated bool `json:"truncated,omitempty"`
}

// tree lists one folder of a repository (?path=, empty for the root), with only what the caller may read.
func (a *api) tree(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	prefix := strings.TrimPrefix(r.URL.Query().Get("path"), "/")
	if prefix != "" && !strings.HasSuffix(prefix, "/") {
		prefix += "/"
	}
	everywhere, err := a.Auth.AllowedEverywhere(r.Context(), p, rp, auth.Read)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := treeList{Path: prefix}
	if everywhere {
		out.Entries, err = a.Artifacts.Tree(r.Context(), rp.ID, prefix, maxTreeEntries+1)
	} else {
		out.Entries, out.Truncated, err = a.checkedTree(r, p, rp, prefix)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	out.Entries = slices.DeleteFunc(out.Entries, func(e artifact.TreeEntry) bool {
		return e.Folder && format.HiddenFolder(rp.Format, e.Name)
	})
	if len(out.Entries) > maxTreeEntries {
		out.Entries, out.Truncated = out.Entries[:maxTreeEntries], true
	}
	if out.Entries == nil {
		out.Entries = []artifact.TreeEntry{}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// checkedTree builds a folder listing from the paths the caller may read, so folders holding nothing readable stay
// hidden.
func (a *api) checkedTree(r *http.Request, p *auth.Principal, rp *repo.Repository, prefix string) ([]artifact.TreeEntry, bool, error) {
	paths, err := a.Artifacts.Paths(r.Context(), rp.ID, prefix, maxCheckedPaths+1)
	if err != nil {
		return nil, false, err
	}
	truncated := len(paths) > maxCheckedPaths
	if truncated {
		paths = paths[:maxCheckedPaths]
	}
	type key struct {
		name   string
		folder bool
	}
	byKey := map[key]*artifact.TreeEntry{}
	for _, pi := range paths {
		ok, err := a.Auth.Allowed(r.Context(), p, rp, pi.Path, auth.Read)
		if err != nil {
			return nil, false, err
		}
		if !ok {
			continue
		}
		rest := pi.Path[len(prefix):]
		name, _, folder := strings.Cut(rest, "/")
		k := key{name, folder}
		e := byKey[k]
		if e == nil {
			e = &artifact.TreeEntry{Name: name, Folder: folder}
			byKey[k] = e
		}
		e.Artifacts++
		e.Size += pi.Size
		if pi.UpdatedAt.After(e.UpdatedAt) {
			e.UpdatedAt = pi.UpdatedAt
		}
	}
	out := make([]artifact.TreeEntry, 0, len(byKey))
	for _, e := range byKey {
		out = append(out, *e)
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Folder != out[j].Folder {
			return out[i].Folder
		}
		return out[i].Name < out[j].Name
	})
	return out, truncated, nil
}

// artifactDetail returns one artifact (?path=); in a virtual repository, the first member's copy.
func (a *api) artifactDetail(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	path := r.URL.Query().Get("path")
	if path == "" {
		a.fail(w, fmt.Errorf("%w: give path", httpx.ErrBadRequest))
		return
	}
	art, err := a.findArtifact(r, rp, path, 0)
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, forCaller(p, art))
}

type searchHit struct {
	Repository string    `json:"repository"`
	Path       string    `json:"path"`
	Size       int64     `json:"size"`
	UpdatedAt  time.Time `json:"updatedAt"`
	PURL       string    `json:"purl,omitempty"`
}

type searchResult struct {
	Results []searchHit `json:"results"`
}

// search finds artifacts whose path or package URL contains ?q=, in the repositories (?repository=, or all) the
// caller may read.
func (a *api) search(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	if len(q) < 2 {
		a.fail(w, fmt.Errorf("%w: q must be at least 2 characters", httpx.ErrBadRequest))
		return
	}
	limit, err := queryInt(r, "limit", 50, 500)
	if err != nil {
		a.fail(w, err)
		return
	}
	all, err := a.Repos.List(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	only := r.URL.Query().Get("repository")
	byID := map[int64]*repo.Repository{}
	checked := map[int64]bool{} // repositories whose results need a per-path check
	var ids []int64
	for _, rp := range all {
		if rp.Kind == repo.Virtual || (only != "" && rp.Name != only) {
			continue
		}
		if ok, err := a.Auth.Allowed(r.Context(), p, rp, "", auth.Read); err != nil || !ok {
			continue
		}
		everywhere, err := a.Auth.AllowedEverywhere(r.Context(), p, rp, auth.Read)
		if err != nil {
			a.fail(w, err)
			return
		}
		byID[rp.ID] = rp
		checked[rp.ID] = !everywhere
		ids = append(ids, rp.ID)
	}
	out := searchResult{Results: []searchHit{}}
	if len(ids) == 0 {
		httpx.JSON(w, http.StatusOK, out)
		return
	}
	// Read extra rows so path-limited grants that hide some still leave a full page.
	hits, err := a.Artifacts.Search(r.Context(), ids, q, limit*4)
	if err != nil {
		a.fail(w, err)
		return
	}
	for _, h := range hits {
		rp := byID[h.RepositoryID]
		if format.Hidden(rp.Format, h.Path) {
			continue
		}
		if checked[h.RepositoryID] {
			if ok, err := a.Auth.Allowed(r.Context(), p, rp, h.Path, auth.Read); err != nil || !ok {
				continue
			}
		}
		out.Results = append(out.Results, searchHit{Repository: rp.Name, Path: h.Path, Size: h.Size, UpdatedAt: h.UpdatedAt, PURL: h.PURL})
		if len(out.Results) == limit {
			break
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}
