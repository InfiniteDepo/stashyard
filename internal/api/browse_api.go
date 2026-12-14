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
	mux.HandleFunc("GET /api/v1/repositories/{name}/properties", a.listProperties)
	mux.HandleFunc("PUT /api/v1/repositories/{name}/properties", a.setProperties)
	mux.HandleFunc("PATCH /api/v1/repositories/{name}/properties", a.setProperties)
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
	props, err := a.Artifacts.Properties(r.Context(), art.ID)
	if err != nil {
		a.fail(w, err)
		return
	}
	sums, err := a.Artifacts.Blobs().Checksums(r.Context(), art.Digest)
	if err != nil {
		a.fail(w, err)
		return
	}
	c := *forCaller(p, art)
	if len(props) > 0 {
		c.Properties = props
	}
	c.SHA1, c.MD5 = sums.SHA1, sums.MD5
	httpx.JSON(w, http.StatusOK, &c)
}

type propertyList struct {
	Items []artifact.PropertySet `json:"items"`
	// Next is the ?after= value of the next page; empty on the last page.
	Next string `json:"next,omitempty"`
}

// listProperties lists the artifacts of a repository that have properties, with their properties, by path
// (?after= and ?limit= page through them). Only paths the caller may read are listed.
func (a *api) listProperties(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.readableRepo(w, r)
	if !ok {
		return
	}
	limit, err := queryInt(r, "limit", 500, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	readable, err := a.readablePaths(r, rp)
	if err != nil {
		a.fail(w, err)
		return
	}
	sets, more, err := a.Artifacts.ListProperties(r.Context(), rp.ID, r.URL.Query().Get("after"), limit, readable)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := propertyList{Items: sets}
	if more && len(sets) > 0 {
		// The last readable path: the cursor says nothing about paths the caller may not read.
		out.Next = sets[len(sets)-1].Path
	}
	httpx.JSON(w, http.StatusOK, out)
}

type propertiesBody struct {
	// Properties replaces every property (PUT).
	Properties map[string]string `json:"properties"`
	// Set and Remove change some properties and keep the others (PATCH).
	Set    map[string]string `json:"set"`
	Remove []string          `json:"remove"`
}

// setProperties replaces (PUT) or changes (PATCH) the properties of the artifact at ?path=. It needs annotate on
// the path, and is audited as artifact.properties with what changed.
func (a *api) setProperties(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if err := artifact.ValidatePath(path); err != nil {
		a.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // message only
		return
	}
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, path, auth.Annotate)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	if rp.Kind == repo.Virtual {
		a.fail(w, fmt.Errorf("%w: %s is a virtual repository; set properties in the member repository that holds the artifact",
			httpx.ErrBadRequest, rp.Name))
		return
	}
	var body propertiesBody
	if err := decode(r, &body); err != nil {
		a.fail(w, err)
		return
	}
	var change artifact.PropertyChange
	if r.Method == http.MethodPut {
		if body.Set != nil || body.Remove != nil {
			a.fail(w, fmt.Errorf("%w: PUT takes properties; use PATCH with set and remove", httpx.ErrBadRequest))
			return
		}
		if body.Properties == nil {
			body.Properties = map[string]string{}
		}
		change, err = a.Artifacts.SetProperties(r.Context(), rp.ID, path, body.Properties)
	} else {
		if body.Properties != nil {
			a.fail(w, fmt.Errorf("%w: PATCH takes set and remove; use PUT to replace every property", httpx.ErrBadRequest))
			return
		}
		change, err = a.Artifacts.MergeProperties(r.Context(), rp.ID, path, body.Set, body.Remove)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	if !change.Empty() {
		a.audit(r, "artifact.properties", rp.Name+"/"+path, map[string]any{"set": change.Set, "removed": change.Removed})
	}
	art, err := a.Artifacts.Get(r.Context(), rp.ID, path)
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	art = forCaller(p, art)
	if art.Properties, err = a.Artifacts.Properties(r.Context(), art.ID); err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, art)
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

// search finds artifacts whose path or package URL contains ?q= and that have every ?property= (key=value, or key
// for any value), in the repositories (?repository=, or all) the caller may read.
func (a *api) search(w http.ResponseWriter, r *http.Request) {
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	q := strings.TrimSpace(r.URL.Query().Get("q"))
	var props []artifact.PropertyMatch
	for _, s := range r.URL.Query()["property"] {
		m, err := artifact.ParsePropertyMatch(s)
		if err != nil {
			a.fail(w, fmt.Errorf("%w: property: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // message only
			return
		}
		props = append(props, m)
	}
	if len(props) > 16 {
		a.fail(w, fmt.Errorf("%w: at most 16 property filters", httpx.ErrBadRequest))
		return
	}
	if len(q) < 2 && (q != "" || len(props) == 0) {
		a.fail(w, fmt.Errorf("%w: q must be at least 2 characters, or give a property filter", httpx.ErrBadRequest))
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
	hits, err := a.Artifacts.Search(r.Context(), ids, q, props, limit*4)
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
