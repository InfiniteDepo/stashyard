// SPDX-License-Identifier: Apache-2.0

package api

import (
	"fmt"
	"net/http"
	"strconv"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func (a *api) registerCleanup(mux *http.ServeMux) {
	if a.Cleanup == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/repositories/{name}/cleanup/preview", a.cleanupPreview)
	mux.HandleFunc("POST /api/v1/repositories/{name}/cleanup/preview", a.cleanupPreview)
	mux.HandleFunc("POST /api/v1/repositories/{name}/cleanup/run", a.cleanupRun)
	mux.HandleFunc("GET /api/v1/repositories/{name}/cleanup/runs", a.cleanupRuns)
	mux.HandleFunc("GET /api/v1/repositories/{name}/trash", a.listTrash)
	mux.HandleFunc("POST /api/v1/repositories/{name}/trash/restore", a.restoreTrash)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}/trash", a.purgeTrash)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}/trash/{id}", a.purgeTrash)
	mux.HandleFunc("PUT /api/v1/repositories/{name}/legal-hold", a.legalHold)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}/legal-hold", a.legalHold)
	mux.HandleFunc("GET /api/v1/build-retention/preview", a.buildRetentionPreview)
	mux.HandleFunc("POST /api/v1/build-retention/preview", a.buildRetentionPreview)
	mux.HandleFunc("GET /api/v1/build-retention/runs", a.buildRetentionRuns)
}

// managedRepo returns the repository in the path if the caller may manage all of it: cleanup and the trash span
// every path, so a manage grant limited to some paths does not suffice.
func (a *api) managedRepo(w http.ResponseWriter, r *http.Request) (*repo.Repository, *auth.Principal, bool) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.AuthorizeEverywhere(r, rp, auth.Manage)
	}
	var p *auth.Principal
	if err == nil {
		p, err = a.Auth.Principal(r)
	}
	if err != nil {
		a.fail(w, err)
		return nil, nil, false
	}
	return rp, p, true
}

func queryInt(r *http.Request, name string, def, maxV int) (int, error) {
	s := r.URL.Query().Get(name)
	if s == "" {
		return def, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 || n > maxV {
		return 0, fmt.Errorf("%w: %s must be 1-%d", httpx.ErrBadRequest, name, maxV)
	}
	return n, nil
}

// cleanupPreview is the dry run: GET previews the saved policy, POST a draft policy in the body.
func (a *api) cleanupPreview(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	limit, err := queryInt(r, "limit", 1000, 100000)
	if err != nil {
		a.fail(w, err)
		return
	}
	var draft *repo.CleanupPolicy
	if r.Method == http.MethodPost {
		draft = &repo.CleanupPolicy{}
		if err := decode(r, draft); err != nil {
			a.fail(w, err)
			return
		}
	}
	pv, err := a.Cleanup.Preview(r.Context(), rp, draft, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, pv)
}

func (a *api) cleanupRun(w http.ResponseWriter, r *http.Request) {
	rp, p, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	id, queued, err := a.Cleanup.Enqueue(r.Context(), a.Pool, rp, cleanup.TriggerManual, p.Name())
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "cleanup.trigger", rp.Name, map[string]any{"job": id, "queued": queued})
	httpx.JSON(w, http.StatusAccepted, gcResponse{Queued: queued, JobID: id})
}

type runList struct {
	Runs []cleanup.RunRecord `json:"runs"`
}

func (a *api) cleanupRuns(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	limit, err := queryInt(r, "limit", 20, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	runs, err := a.Cleanup.Runs(r.Context(), rp, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	if runs == nil {
		runs = []cleanup.RunRecord{}
	}
	httpx.JSON(w, http.StatusOK, runList{Runs: runs})
}

type trashList struct {
	Entries []cleanup.TrashEntry `json:"entries"`
	// Next, when set, is the `after` value for the next page.
	Next int64 `json:"next,omitempty"`
}

func (a *api) listTrash(w http.ResponseWriter, r *http.Request) {
	rp, _, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	limit, err := queryInt(r, "limit", 100, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	var after int64
	if s := r.URL.Query().Get("after"); s != "" {
		if after, err = strconv.ParseInt(s, 10, 64); err != nil {
			a.fail(w, fmt.Errorf("%w: after must be a trash entry id", httpx.ErrBadRequest))
			return
		}
	}
	entries, err := a.Cleanup.ListTrash(r.Context(), rp, r.URL.Query().Get("prefix"), after, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := trashList{Entries: entries}
	if out.Entries == nil {
		out.Entries = []cleanup.TrashEntry{}
	}
	if len(entries) == limit {
		out.Next = entries[len(entries)-1].ID
	}
	httpx.JSON(w, http.StatusOK, out)
}

type restoreRequest struct {
	IDs []int64 `json:"ids"`
	// Prefix restores every entry under it when IDs is empty; "" with an explicit all restores everything.
	Prefix string `json:"prefix"`
	All    bool   `json:"all"`
}

func (a *api) restoreTrash(w http.ResponseWriter, r *http.Request) {
	rp, p, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	var in restoreRequest
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	if len(in.IDs) == 0 && in.Prefix == "" && !in.All {
		a.fail(w, fmt.Errorf("%w: give ids, a prefix, or all: true", httpx.ErrBadRequest))
		return
	}
	if len(in.IDs) > 10000 {
		a.fail(w, fmt.Errorf("%w: at most 10000 ids at a time", httpx.ErrBadRequest))
		return
	}
	// A replica holds what its home holds: a restore there would be undone by the next pull.
	if err := auth.ReplicaWrite(rp, auth.Deploy); err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.Cleanup.Restore(r.Context(), rp, in.IDs, in.Prefix, p.Name(), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, res)
}

type purgeResult struct {
	Purged int64 `json:"purged"`
}

// purgeTrash deletes one trash entry now, or the whole trash of the repository.
func (a *api) purgeTrash(w http.ResponseWriter, r *http.Request) {
	rp, p, ok := a.managedRepo(w, r)
	if !ok {
		return
	}
	var ids []int64
	if s := r.PathValue("id"); s != "" {
		id, err := strconv.ParseInt(s, 10, 64)
		if err != nil {
			a.fail(w, fmt.Errorf("%w: invalid trash entry id", httpx.ErrBadRequest))
			return
		}
		ids = []int64{id}
	}
	n, err := a.Cleanup.PurgeTrash(r.Context(), rp, ids, p.Name(), a.Auth.ClientIP(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	if len(ids) == 1 && n == 0 {
		a.fail(w, fmt.Errorf("%w: trash entry %d", httpx.ErrNotFound, ids[0]))
		return
	}
	httpx.JSON(w, http.StatusOK, purgeResult{Purged: n})
}

// legalHold places (PUT) or releases (DELETE) a legal hold on the artifact at ?path=.
// legalHold sets or releases the hold on one artifact; manage on that artifact's path is enough.
func (a *api) legalHold(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Query().Get("path")
	if err := artifact.ValidatePath(path); err != nil {
		a.fail(w, err)
		return
	}
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, path, auth.Manage)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	hold := r.Method == http.MethodPut
	var art *artifact.Artifact
	if rp.IsReplica() && a.Replication != nil {
		// A hold placed at a replica is the replica's own: the puller parks the home's changes to the path as
		// divergence until it is released (docs/replication.md).
		art, err = a.Replication.SetLocalHold(r.Context(), rp, path, hold, a.Auth.Actor(r))
	} else {
		art, err = a.Artifacts.SetLegalHold(r.Context(), rp.ID, path, hold)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	action := "artifact.hold"
	if !hold {
		action = "artifact.release"
	}
	a.audit(r, action, rp.Name+"/"+path, nil)
	httpx.JSON(w, http.StatusOK, art)
}

// buildRetentionPreview is the dry run of build retention (ADR 0022), for admins: GET previews the saved setting,
// POST a draft in the body.
func (a *api) buildRetentionPreview(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	limit, err := queryInt(r, "limit", 1000, 100000)
	if err != nil {
		a.fail(w, err)
		return
	}
	var draft *repo.BuildRetention
	if r.Method == http.MethodPost {
		draft = &repo.BuildRetention{}
		if err := decode(r, draft); err != nil {
			a.fail(w, err)
			return
		}
	}
	pv, err := a.Cleanup.PreviewBuilds(r.Context(), draft, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, pv)
}

type buildRunList struct {
	Runs []cleanup.BuildRunRecord `json:"runs"`
}

func (a *api) buildRetentionRuns(w http.ResponseWriter, r *http.Request) {
	if !a.admin(w, r) {
		return
	}
	limit, err := queryInt(r, "limit", 20, 1000)
	if err != nil {
		a.fail(w, err)
		return
	}
	runs, err := a.Cleanup.BuildRuns(r.Context(), limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	if runs == nil {
		runs = []cleanup.BuildRunRecord{}
	}
	httpx.JSON(w, http.StatusOK, buildRunList{Runs: runs})
}
