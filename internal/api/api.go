// SPDX-License-Identifier: Apache-2.0

// Package api serves the versioned REST API under /api/v1 (see api/openapi.yaml). The portal and the CLI use only
// this API, and every permission check happens here.
package api

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"strconv"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// GCJobKind is the job that runs blob garbage collection.
const GCJobKind = "blob.gc"

// maxBody bounds JSON request bodies.
const maxBody = 1 << 20

// Deps are the API's collaborators.
type Deps struct {
	Pool      *pgxpool.Pool
	Repos     *repo.Store
	Artifacts *artifact.Store
	Auth      auth.Authorizer
	Kick      func()
	NodeID    string
	Log       *slog.Logger
}

type api struct{ Deps }

// Register adds the API routes to mux.
func Register(mux *http.ServeMux, d Deps) {
	a := &api{d}
	mux.HandleFunc("GET /api/v1/repositories", a.listRepos)
	mux.HandleFunc("POST /api/v1/repositories", a.createRepo)
	mux.HandleFunc("GET /api/v1/repositories/{name}", a.getRepo)
	mux.HandleFunc("PUT /api/v1/repositories/{name}", a.updateRepo)
	mux.HandleFunc("DELETE /api/v1/repositories/{name}", a.deleteRepo)
	mux.HandleFunc("GET /api/v1/repositories/{name}/artifacts", a.listArtifacts)
	mux.HandleFunc("GET /api/v1/system/info", a.info)
	mux.HandleFunc("POST /api/v1/system/gc", a.gc)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusNotFound, httpx.ErrorBody{Error: "no such API endpoint"})
	})
}

func (a *api) fail(w http.ResponseWriter, err error) { httpx.Error(w, a.Log, err) }

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: invalid JSON body: %v", httpx.ErrBadRequest, err) //nolint:errorlint // message only
	}
	return nil
}

type repoList struct {
	Repositories []*repo.Repository `json:"repositories"`
}

func (a *api) listRepos(w http.ResponseWriter, r *http.Request) {
	all, err := a.Repos.List(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	visible := make([]*repo.Repository, 0, len(all))
	for _, rp := range all {
		if a.Auth.Authorize(r, rp, auth.Read) == nil {
			visible = append(visible, rp)
		}
	}
	httpx.JSON(w, http.StatusOK, repoList{Repositories: visible})
}

func (a *api) createRepo(w http.ResponseWriter, r *http.Request) {
	if err := a.Auth.Admin(r); err != nil {
		a.fail(w, err)
		return
	}
	var in repo.Repository
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.Repos.Create(r.Context(), &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.Log.Info("repository created", "repo", out.Name, "format", out.Format, "kind", out.Kind)
	w.Header().Set("Location", "/api/v1/repositories/"+out.Name)
	httpx.JSON(w, http.StatusCreated, out)
}

func (a *api) getRepo(w http.ResponseWriter, r *http.Request) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, auth.Read)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, rp)
}

func (a *api) updateRepo(w http.ResponseWriter, r *http.Request) {
	if err := a.Auth.Admin(r); err != nil {
		a.fail(w, err)
		return
	}
	var in repo.Repository
	if err := decode(r, &in); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if in.Name != "" && in.Name != name {
		a.fail(w, fmt.Errorf("%w: repositories cannot be renamed", repo.ErrInvalid))
		return
	}
	out, err := a.Repos.Update(r.Context(), name, &in)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.Log.Info("repository updated", "repo", name)
	httpx.JSON(w, http.StatusOK, out)
}

func (a *api) deleteRepo(w http.ResponseWriter, r *http.Request) {
	if err := a.Auth.Admin(r); err != nil {
		a.fail(w, err)
		return
	}
	name := r.PathValue("name")
	if err := a.Repos.Delete(r.Context(), name); err != nil {
		a.fail(w, err)
		return
	}
	a.Log.Info("repository deleted", "repo", name)
	w.WriteHeader(http.StatusNoContent)
}

type artifactList struct {
	Artifacts []*artifact.Artifact `json:"artifacts"`
	// Next, when set, is the `after` value for the next page.
	Next string `json:"next,omitempty"`
}

func (a *api) listArtifacts(w http.ResponseWriter, r *http.Request) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, auth.Read)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	q := r.URL.Query()
	limit := 100
	if s := q.Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-1000", httpx.ErrBadRequest))
			return
		}
		limit = n
	}
	list, err := a.Artifacts.List(r.Context(), rp.ID, q.Get("prefix"), q.Get("after"), limit+1)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := artifactList{Artifacts: list}
	if out.Artifacts == nil {
		out.Artifacts = []*artifact.Artifact{}
	}
	if len(list) > limit {
		out.Artifacts = list[:limit]
		out.Next = list[limit-1].Path
	}
	httpx.JSON(w, http.StatusOK, out)
}

type systemInfo struct {
	Version       string   `json:"version"`
	Commit        string   `json:"commit"`
	Node          string   `json:"node"`
	SchemaVersion int      `json:"schemaVersion"`
	Formats       []string `json:"formats"`
}

func (a *api) info(w http.ResponseWriter, r *http.Request) {
	v, err := db.SchemaVersion(r.Context(), a.Pool)
	if err != nil {
		a.fail(w, err)
		return
	}
	var formats []string
	for _, f := range format.All() {
		formats = append(formats, f.Name())
	}
	httpx.JSON(w, http.StatusOK, systemInfo{
		Version: buildinfo.Version, Commit: buildinfo.Commit, Node: a.NodeID, SchemaVersion: v, Formats: formats,
	})
}

type gcResponse struct {
	Queued bool  `json:"queued"`
	JobID  int64 `json:"jobId,omitempty"`
}

func (a *api) gc(w http.ResponseWriter, r *http.Request) {
	if err := a.Auth.Admin(r); err != nil {
		a.fail(w, err)
		return
	}
	id, queued, err := jobs.Enqueue(r.Context(), a.Pool, GCJobKind, struct{}{}, jobs.EnqueueOptions{UniqueKey: "manual:" + GCJobKind})
	if err != nil {
		a.fail(w, err)
		return
	}
	if a.Kick != nil {
		a.Kick()
	}
	httpx.JSON(w, http.StatusAccepted, gcResponse{Queued: queued, JobID: id})
}
