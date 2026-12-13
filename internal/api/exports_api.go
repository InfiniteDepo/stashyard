// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"

	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func (a *api) registerExports(mux *http.ServeMux) {
	if a.Exports == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/repositories/{name}/exports", a.exportStatus)
	mux.HandleFunc("POST /api/v1/repositories/{name}/exports/retry", a.retryExports)
}

// exportRepo is managedRepo for a repository that can have export targets.
func (a *api) exportRepo(w http.ResponseWriter, r *http.Request) (*repo.Repository, bool) {
	rp, _, ok := a.managedRepo(w, r)
	if !ok {
		return nil, false
	}
	if rp.Kind != repo.Local || !repo.HasFeature(rp.Format, repo.FeatureExportTargets) {
		a.fail(w, fmt.Errorf("%w: export targets apply to %s local repositories only", httpx.ErrBadRequest,
			repo.FormatsWithText(repo.FeatureExportTargets)))
		return nil, false
	}
	return rp, true
}

func (a *api) exportStatus(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.exportRepo(w, r)
	if !ok {
		return
	}
	limit, err := queryInt(r, "limit", 100, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	st, err := a.Exports.Status(r.Context(), rp.ID, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, st)
}

type retryExportsRequest struct {
	// IDs are the failed exports to retry; empty retries every failed export of the repository.
	IDs []int64 `json:"ids"`
}

type retryExportsResponse struct {
	Retried int64 `json:"retried"`
}

func (a *api) retryExports(w http.ResponseWriter, r *http.Request) {
	rp, ok := a.exportRepo(w, r)
	if !ok {
		return
	}
	var in retryExportsRequest
	if err := decodeOptional(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if len(in.IDs) > 1000 {
		a.fail(w, fmt.Errorf("%w: at most 1000 ids", httpx.ErrBadRequest))
		return
	}
	n, err := a.Exports.Retry(r.Context(), rp.ID, in.IDs)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.Log.Info("exports retried", "repo", rp.Name, "count", n)
	a.audit(r, "export.retry", rp.Name, map[string]any{"retried": n, "ids": in.IDs})
	httpx.JSON(w, http.StatusOK, retryExportsResponse{Retried: n})
}
