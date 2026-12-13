// SPDX-License-Identifier: Apache-2.0

package api

import (
	"errors"
	"fmt"
	"net/http"

	"github.com/jackc/pgx/v5"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/system"
)

func (a *api) registerSystem(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/system/nodes", a.nodes)
	mux.HandleFunc("GET /api/v1/system/storage", a.storage)
	mux.HandleFunc("GET /api/v1/system/jobs", a.jobQueue)
	mux.HandleFunc("GET /api/v1/repositories/{name}/usage", a.repoUsage)
}

type nodeList struct {
	Nodes []system.Node `json:"nodes"`
}

func (a *api) nodes(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	nodes, err := system.Nodes(r.Context(), a.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	if nodes == nil {
		nodes = []system.Node{}
	}
	httpx.JSON(w, http.StatusOK, nodeList{Nodes: nodes})
}

func (a *api) storage(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	s, err := system.StorageUsage(r.Context(), a.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	if s.Repositories == nil {
		s.Repositories = []system.RepoUsage{}
	}
	httpx.JSON(w, http.StatusOK, s)
}

// repoUsage reports a repository's storage usage and quota to the users who may read all of it.
func (a *api) repoUsage(w http.ResponseWriter, r *http.Request) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		// Totals cover every path, so a reader limited to some paths may not see them.
		err = a.Auth.AuthorizeEverywhere(r, rp, auth.Read)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	u, err := system.RepositoryUsage(r.Context(), a.Pool, rp.Name)
	if errors.Is(err, pgx.ErrNoRows) {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, rp.Name) // deleted meanwhile
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, u)
}

func (a *api) jobQueue(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	state := r.URL.Query().Get("state")
	switch state {
	case "", "queued", "running", "succeeded", "failed":
	default:
		a.fail(w, fmt.Errorf("%w: state must be queued, running, succeeded or failed", httpx.ErrBadRequest))
		return
	}
	limit, err := queryInt(r, "limit", 50, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	j, err := system.JobQueue(r.Context(), a.Pool, state, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	if j.Counts == nil {
		j.Counts = []system.JobCount{}
	}
	if j.Jobs == nil {
		j.Jobs = []system.Job{}
	}
	httpx.JSON(w, http.StatusOK, j)
}
