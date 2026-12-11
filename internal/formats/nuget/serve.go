// SPDX-License-Identifier: Apache-2.0

package nuget

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// writeJSON serves a generated document, with a digest ETag.
func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		httpx.JSON(w, http.StatusInternalServerError, httpx.ErrorBody{Error: "encode response"})
		return
	}
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	h := w.Header()
	h.Set("ETag", etag)
	h.Set("Cache-Control", "private, max-age=0, must-revalidate")
	h.Set("X-Content-Type-Options", "nosniff")
	for t := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimPrefix(strings.TrimSpace(t), "W/") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	h.Set("Content-Type", "application/json; charset=utf-8")
	h.Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- a JSON document served as application/json with nosniff
	}
}

func (h *handler) base(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + url.PathEscape(rp.Name)
}

type resource struct {
	ID      string `json:"@id"`
	Type    string `json:"@type"`
	Comment string `json:"comment,omitempty"`
}

// serviceIndex lists the resources clients find the repository's endpoints by.
func (h *handler) serviceIndex(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	base := h.base(r, rp)
	var res []resource
	add := func(id, comment string, types ...string) {
		for _, t := range types {
			res = append(res, resource{ID: id, Type: t, Comment: comment})
		}
	}
	add(base+"/v3-flatcontainer/", "Package versions, packages and manifests", "PackageBaseAddress/3.0.0")
	add(base+"/api/v2/package", "Push and delete packages", "PackagePublish/2.0.0")
	add(base+"/v3/registration/", "Package metadata", "RegistrationsBaseUrl", "RegistrationsBaseUrl/3.0.0-rc",
		"RegistrationsBaseUrl/3.0.0-beta", "RegistrationsBaseUrl/3.4.0", "RegistrationsBaseUrl/3.6.0")
	add(base+"/v3/search", "Search packages stored or cached here", "SearchQueryService",
		"SearchQueryService/3.0.0-rc", "SearchQueryService/3.0.0-beta", "SearchQueryService/3.5.0")
	writeJSON(w, r, map[string]any{"version": "3.0.0", "resources": res})
}

// version is a package version found in a repository, with its manifest if the repository stores the package.
type version struct {
	v string
	m *manifest
}

// versions lists a package's versions in rp: stored ones, and for remotes the upstream's (stored only, without
// asking upstreams, if storedOnly). found is false if rp does not have the package at all. Through a virtual
// repository, remote versions of a package a local member hosts are left out (dependency confusion).
func (h *handler) versions(r *http.Request, rp *repo.Repository, id string, depth int, localOnly, storedOnly bool) (vs []version, found bool, err error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local, repo.Remote:
		if rp.Kind == repo.Remote && (localOnly || !allowed(rp.Remote, id)) {
			return nil, false, nil
		}
		if rp.Kind == repo.Remote && !storedOnly {
			return h.remoteVersions(ctx, rp, id)
		}
		after := ""
		for {
			page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, id+"/", 2, after, 1000)
			if err != nil {
				return nil, false, err
			}
			for _, a := range page {
				ver, file, _ := strings.Cut(a.Path[len(id)+1:], "/")
				if file != id+"."+ver+".nupkg" {
					continue
				}
				var m *manifest
				if len(a.Metadata) > 0 {
					m = &manifest{}
					if json.Unmarshal(a.Metadata, m) != nil || m.ID == "" { // cached packages have none
						m = nil
					}
				}
				vs = append(vs, version{v: ver, m: m})
			}
			if len(page) < 1000 {
				return vs, len(vs) > 0, nil
			}
			after = page[len(page)-1].Path
		}
	case repo.Virtual:
		members, err := h.members(r, rp, id, depth)
		if err != nil {
			return nil, false, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), id, depth+1); err != nil {
				return nil, false, err
			}
		}
		seen := map[string]bool{}
		var firstErr error
		for _, m := range members {
			mvs, ok, err := h.versions(r, m, id, depth+1, localOnly, storedOnly)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			found = found || ok
			for _, v := range mvs {
				if !seen[v.v] { // the first member to have a version serves it
					seen[v.v] = true
					vs = append(vs, v)
				}
			}
		}
		if !found && firstErr != nil {
			return nil, false, firstErr
		}
		return vs, found, nil
	}
	return nil, false, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

func sortVersions(vs []version) {
	slices.SortStableFunc(vs, func(a, b version) int { return compareVersions(a.v, b.v) })
}

// packageVersions answers versions for a request: 404 if no repository has the package.
func (h *handler) packageVersions(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id string) ([]version, bool) {
	if !validID(id) || id != strings.ToLower(id) {
		h.fail(w, fmt.Errorf("%w: package %s", httpx.ErrNotFound, id))
		return nil, false
	}
	if err := h.authorize(r, rp, id, auth.Read); err != nil {
		h.fail(w, err)
		return nil, false
	}
	vs, found, err := h.versions(r, rp, id, 0, false, false)
	if err == nil && !found {
		err = fmt.Errorf("%w: package %s", httpx.ErrNotFound, id)
	}
	if err != nil {
		h.fail(w, err)
		return nil, false
	}
	sortVersions(vs)
	return vs, true
}

// versionsIndex is the flat container's version list: lower-case normalized versions, oldest first.
func (h *handler) versionsIndex(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id string) {
	vs, ok := h.packageVersions(w, r, rp, id)
	if !ok {
		return
	}
	out := make([]string, len(vs))
	for i, v := range vs {
		out[i] = v.v
	}
	writeJSON(w, r, map[string]any{"versions": out})
}

// resolve finds a package version's file (ext ".nupkg" or ".nuspec") in rp.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, id, ver, ext string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := nupkgPath(id, ver)
	if ext == ".nuspec" {
		p = nuspecPath(id, ver)
	}
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, id) {
			return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, id, ver)
		}
		return h.remoteFile(ctx, rp, id, ver, p)
	case repo.Virtual:
		members, err := h.members(r, rp, id, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), id, depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, m := range members {
			a, err := h.resolve(r, m, id, ver, ext, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, id, ver)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// file serves a package (through the vulnerability gate) or its manifest from the flat container.
func (h *handler) file(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id, ver, name string) {
	id, ver, ok := pkgRef(id, ver)
	ext := ""
	switch {
	case !ok:
	case name == id+"."+ver+".nupkg":
		ext = ".nupkg"
	case name == id+".nuspec":
		ext = ".nuspec"
	}
	if ext == "" {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.authorize(r, rp, id, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, id, ver, ext, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if ext == ".nuspec" {
		a.ContentType = "application/xml"
		format.StreamArtifact(w, r, h.svc, a)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

type (
	regDependency struct {
		ID    string `json:"id"`
		Range string `json:"range,omitempty"`
	}
	regGroup struct {
		TargetFramework string          `json:"targetFramework,omitempty"`
		Dependencies    []regDependency `json:"dependencies,omitempty"`
	}
	catalogEntry struct {
		ID                string     `json:"@id"`
		PackageID         string     `json:"id"`
		Version           string     `json:"version"`
		Listed            bool       `json:"listed"`
		PackageContent    string     `json:"packageContent"`
		Title             string     `json:"title,omitempty"`
		Description       string     `json:"description,omitempty"`
		Summary           string     `json:"summary,omitempty"`
		Authors           string     `json:"authors,omitempty"`
		Tags              []string   `json:"tags,omitempty"`
		ProjectURL        string     `json:"projectUrl,omitempty"`
		LicenseExpression string     `json:"licenseExpression,omitempty"`
		DependencyGroups  []regGroup `json:"dependencyGroups,omitempty"`
	}
	regLeaf struct {
		ID             string       `json:"@id"`
		CatalogEntry   catalogEntry `json:"catalogEntry"`
		PackageContent string       `json:"packageContent"`
		Registration   string       `json:"registration"`
	}
	regPage struct {
		ID    string    `json:"@id"`
		Count int       `json:"count"`
		Items []regLeaf `json:"items"`
		Lower string    `json:"lower"`
		Upper string    `json:"upper"`
	}
)

// registration is a package's registration index, with every version inlined in one page. Versions this server
// stores carry their manifest's metadata and dependencies; versions only an upstream has carry their id and
// version (clients restore through the flat container, which has the rest).
func (h *handler) registration(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id string) {
	vs, ok := h.packageVersions(w, r, rp, id)
	if !ok {
		return
	}
	base := h.base(r, rp)
	index := base + "/v3/registration/" + id + "/index.json"
	page := regPage{ID: index + "#page/" + vs[0].v + "/" + vs[len(vs)-1].v, Count: len(vs), Lower: vs[0].v, Upper: vs[len(vs)-1].v}
	for _, v := range vs {
		content := base + "/v3-flatcontainer/" + id + "/" + v.v + "/" + id + "." + v.v + ".nupkg"
		leafID := base + "/v3/registration/" + id + "/" + v.v + ".json"
		ce := catalogEntry{ID: leafID, PackageID: id, Version: v.v, Listed: true, PackageContent: content}
		if m := v.m; m != nil {
			ce.PackageID, ce.Version = m.ID, m.Version
			ce.Title, ce.Description, ce.Summary, ce.Authors = m.Title, m.Description, m.Summary, m.Authors
			ce.Tags = strings.Fields(m.Tags)
			ce.ProjectURL, ce.LicenseExpression = m.ProjectURL, m.License
			for _, g := range m.DependencyGroups {
				rg := regGroup{TargetFramework: g.TargetFramework}
				for _, d := range g.Dependencies {
					rg.Dependencies = append(rg.Dependencies, regDependency(d))
				}
				ce.DependencyGroups = append(ce.DependencyGroups, rg)
			}
		}
		page.Items = append(page.Items, regLeaf{ID: leafID, CatalogEntry: ce, PackageContent: content, Registration: index})
	}
	writeJSON(w, r, map[string]any{"@id": index, "count": 1, "items": []regPage{page}})
}

// packageIDs adds the lower-case IDs of the packages stored or cached in rp that the caller may read; through a
// virtual repository, the caller must be able to read the package in each repository along the way.
func (h *handler) packageIDs(r *http.Request, rp *repo.Repository, ids map[string]bool, depth int) error {
	found := map[string]bool{}
	switch rp.Kind {
	case repo.Local, repo.Remote:
		entries, err := h.svc.Artifacts.Tree(r.Context(), rp.ID, "", 100000)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Folder && validID(e.Name) {
				found[e.Name] = true
			}
		}
	case repo.Virtual:
		members, err := h.members(r, rp, "", depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.packageIDs(r, m, found, depth+1); err != nil {
				return err
			}
		}
	}
	all := h.readsEverything(r, rp)
	for id := range found {
		if all || h.authorize(r, rp, id, auth.Read) == nil {
			ids[id] = true
		}
	}
	return nil
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

type (
	searchVersion struct {
		Version   string `json:"version"`
		Downloads int    `json:"downloads"`
		ID        string `json:"@id"`
	}
	searchResult struct {
		ID             string          `json:"@id"`
		Type           string          `json:"@type"`
		Registration   string          `json:"registration"`
		PackageID      string          `json:"id"`
		Version        string          `json:"version"`
		Title          string          `json:"title,omitempty"`
		Description    string          `json:"description,omitempty"`
		Summary        string          `json:"summary,omitempty"`
		Authors        []string        `json:"authors,omitempty"`
		Tags           []string        `json:"tags,omitempty"`
		ProjectURL     string          `json:"projectUrl,omitempty"`
		TotalDownloads int             `json:"totalDownloads"`
		Verified       bool            `json:"verified"`
		Versions       []searchVersion `json:"versions"`
	}
)

// search finds packages stored or cached here whose ID contains the query (case-insensitive); it does not ask
// upstreams. Supports q, skip, take and prerelease.
func (h *handler) search(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	q := r.URL.Query()
	skip, _ := strconv.Atoi(q.Get("skip"))
	take, err := strconv.Atoi(q.Get("take"))
	if err != nil || take <= 0 {
		take = 20
	}
	skip, take = max(skip, 0), min(take, 1000)
	pre := q.Get("prerelease") == "true"
	terms := strings.Fields(strings.ToLower(q.Get("q")))
	for i, t := range terms { // NuGet's ID fields (id:foo and its long form) search like a bare term
		if k, v, ok := strings.Cut(t, ":"); ok && (k == "packageid" || k == "id") { //nolint:misspell // a NuGet search field
			terms[i] = v
		}
	}
	ids := map[string]bool{}
	if err := h.packageIDs(r, rp, ids, 0); err != nil {
		h.fail(w, err)
		return
	}
	var matched []string
	for id := range ids {
		ok := true
		for _, t := range terms {
			ok = ok && strings.Contains(id, t)
		}
		if ok {
			matched = append(matched, id)
		}
	}
	slices.Sort(matched)
	base := h.base(r, rp)
	data := []searchResult{}
	total := 0
	for _, id := range matched {
		vs, _, err := h.versions(r, rp, id, 0, false, true)
		if err != nil {
			h.fail(w, err)
			return
		}
		vs = slices.DeleteFunc(vs, func(v version) bool { return !pre && prerelease(v.v) })
		if len(vs) == 0 {
			continue
		}
		total++
		if total <= skip || len(data) >= take {
			continue
		}
		sortVersions(vs)
		latest := vs[len(vs)-1]
		reg := base + "/v3/registration/" + id + "/index.json"
		res := searchResult{ID: reg, Type: "Package", Registration: reg, PackageID: id, Version: latest.v, Versions: []searchVersion{}}
		if m := latest.m; m != nil {
			res.PackageID, res.Version, res.Title, res.Description, res.Summary = m.ID, m.Version, m.Title, m.Description, m.Summary
			res.Tags, res.ProjectURL = strings.Fields(m.Tags), m.ProjectURL
			for a := range strings.SplitSeq(m.Authors, ",") {
				if a = strings.TrimSpace(a); a != "" {
					res.Authors = append(res.Authors, a)
				}
			}
		}
		for _, v := range vs {
			res.Versions = append(res.Versions, searchVersion{Version: v.v, ID: base + "/v3/registration/" + id + "/" + v.v + ".json"})
		}
		data = append(data, res)
	}
	writeJSON(w, r, map[string]any{"totalHits": total, "data": data})
}
