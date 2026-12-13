// SPDX-License-Identifier: Apache-2.0

package api

import (
	"context"
	"errors"
	"fmt"
	"maps"
	"net/http"
	"slices"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/release"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxMemberDepth bounds nested virtual repositories when resolving a release's artifacts.
const maxMemberDepth = 8

func (a *api) registerReleases(mux *http.ServeMux) {
	if a.Releases == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/repositories/{name}/releases", a.listReleases)
	mux.HandleFunc("POST /api/v1/repositories/{name}/releases", a.createRelease)
	mux.HandleFunc("GET /api/v1/repositories/{name}/releases/{release}", a.getRelease)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}/releases/{release}", a.deleteRelease)
}

// virtualRepo returns the virtual repository in the path if the caller may perform action on all of it.
func (a *api) virtualRepo(w http.ResponseWriter, r *http.Request, action auth.Action) (*repo.Repository, bool) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.AuthorizeEverywhere(r, rp, action)
	}
	if err == nil && rp.Kind != repo.Virtual {
		err = fmt.Errorf("%w: releases belong to virtual repositories", httpx.ErrBadRequest)
	}
	if err != nil {
		a.fail(w, err)
		return nil, false
	}
	return rp, true
}

type releaseList struct {
	Releases []*release.Release `json:"releases"`
}

func (a *api) listReleases(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.virtualRepo(w, r, auth.Read)
	if !ok {
		return
	}
	rels, err := a.Releases.List(r.Context(), rp.ID, rp.Name)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, releaseList{Releases: rels})
}

func (a *api) getRelease(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.virtualRepo(w, r, auth.Read)
	if !ok {
		return
	}
	rel, err := a.Releases.Get(r.Context(), rp.ID, rp.Name, r.PathValue("release"))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, rel)
}

type releaseRequest struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Artifacts   []struct {
		// Repository, if set, names the member holding the artifact; otherwise the first member that stores the
		// path, in the virtual repository's order, is used.
		Repository string `json:"repository"`
		Path       string `json:"path"`
	} `json:"artifacts"`
}

// createRelease records a release of the virtual repository. Since it protects artifacts of the members, the
// caller needs manage on the virtual repository and on each artifact's path in its member.
func (a *api) createRelease(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.virtualRepo(w, r, auth.Manage)
	if !ok {
		return
	}
	var req releaseRequest
	if err := decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	if len(req.Artifacts) == 0 || len(req.Artifacts) > release.MaxArtifacts {
		a.fail(w, fmt.Errorf("%w: a release holds 1-%d artifacts", httpx.ErrBadRequest, release.MaxArtifacts))
		return
	}
	members, err := a.storingMembers(r.Context(), rp, 0, map[string]bool{})
	if err != nil {
		a.fail(w, err)
		return
	}
	pins := make([]release.Pin, 0, len(req.Artifacts))
	paths := map[*repo.Repository][]string{}
	for _, item := range req.Artifacts {
		if err := artifact.ValidatePath(item.Path); err != nil {
			a.fail(w, err)
			return
		}
		m, err := a.memberHolding(r.Context(), members, item.Repository, item.Path)
		if err == nil {
			err = a.Auth.Authorize(r, m, item.Path, auth.Manage)
		}
		if err != nil {
			a.fail(w, err)
			return
		}
		pins = append(pins, release.Pin{RepositoryID: m.ID, Repository: m.Name, Path: item.Path})
		paths[m] = append(paths[m], item.Path)
	}
	// Metadata the server generates or refreshes (indexes, a remote's cached documents) changes under a pin: it
	// cannot be released.
	for m, ps := range paths {
		maintained, err := cleanup.Maintained(r.Context(), a.Pool, m, ps)
		if err != nil {
			a.fail(w, err)
			return
		}
		if len(maintained) > 0 {
			bad := slices.Sorted(maps.Keys(maintained))
			a.fail(w, fmt.Errorf("%w: %s/%s is metadata the server maintains (%s), not an artifact a release can pin",
				httpx.ErrBadRequest, m.Name, bad[0], maintained[bad[0]]))
			return
		}
	}
	rel, err := a.Releases.Create(r.Context(), rp.ID, rp.Name, req.Name, req.Description, a.Auth.Actor(r), pins)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "release.create", rp.Name+"/"+rel.Name, map[string]any{"artifacts": rel.Count})
	httpx.JSON(w, http.StatusCreated, rel)
}

// storingMembers returns the local and remote repositories behind a virtual repository, in search order.
func (a *api) storingMembers(ctx context.Context, rp *repo.Repository, depth int, seen map[string]bool) ([]*repo.Repository, error) {
	if rp.Virtual == nil || depth > maxMemberDepth {
		return nil, nil
	}
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if seen[name] {
			continue
		}
		seen[name] = true
		m, err := a.Repos.Get(ctx, name)
		if errors.Is(err, repo.ErrNotFound) {
			continue
		}
		if err != nil {
			return nil, err
		}
		if m.Kind == repo.Virtual {
			nested, err := a.storingMembers(ctx, m, depth+1, seen)
			if err != nil {
				return nil, err
			}
			out = append(out, nested...)
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// memberHolding finds the member that stores path: the one named, or the first that has it.
func (a *api) memberHolding(ctx context.Context, members []*repo.Repository, name, path string) (*repo.Repository, error) {
	for _, m := range members {
		if name != "" && m.Name != name {
			continue
		}
		_, err := a.Artifacts.Get(ctx, m.ID, path)
		if err == nil {
			return m, nil
		}
		if !errors.Is(err, artifact.ErrNotFound) {
			return nil, err
		}
		if name != "" {
			return nil, err
		}
	}
	if name != "" {
		return nil, fmt.Errorf("%w: %s is not a local or remote member of the virtual repository", httpx.ErrBadRequest, name)
	}
	return nil, fmt.Errorf("%w: no member stores %s", artifact.ErrNotFound, path)
}

func (a *api) deleteRelease(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.virtualRepo(w, r, auth.Manage)
	if !ok {
		return
	}
	name := r.PathValue("release")
	if err := a.Releases.Delete(r.Context(), rp.ID, rp.Name, name); err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "release.delete", rp.Name+"/"+name, nil)
	w.WriteHeader(http.StatusNoContent)
}
