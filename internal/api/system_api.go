// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/system"
)

func (a *api) registerSystem(mux *http.ServeMux) {
	mux.HandleFunc("GET /api/v1/system/nodes", a.nodes)
	mux.HandleFunc("GET /api/v1/system/storage", a.storage)
	mux.HandleFunc("GET /api/v1/system/jobs", a.jobQueue)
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
