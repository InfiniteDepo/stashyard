// SPDX-License-Identifier: Apache-2.0

// Package api serves the versioned REST API under /api/v1 (see api/openapi.yaml). The portal and the CLI use only
// this API, and every permission check happens here.
package api

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/jackc/pgx/v5/pgxpool"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/audit"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/buildinfo"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/export"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/iam"
	"github.com/infinitedepo/stashyard/internal/jobs"
	"github.com/infinitedepo/stashyard/internal/release"
	"github.com/infinitedepo/stashyard/internal/replication"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/settings"
	"github.com/infinitedepo/stashyard/internal/sso"
	"github.com/infinitedepo/stashyard/internal/vuln"
	"github.com/infinitedepo/stashyard/internal/webhook"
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
	Auth      *auth.Service
	IAM       *iam.Store
	Audit     *audit.Log
	SSO       *sso.SSO
	CI        *sso.CIExchange
	// Vuln is the vulnerability gate; nil leaves out its endpoints.
	Vuln *vuln.Gate
	// Cleanup runs cleanup policies; nil leaves out its endpoints.
	Cleanup *cleanup.Service
	// Releases stores virtual repository releases; nil leaves out their endpoints.
	Releases *release.Store
	// Builds stores build info and promotes builds; nil leaves out their endpoints.
	Builds *builds.Store
	// Exports reports and retries exports to export targets; nil leaves out its endpoints.
	Exports *export.Service
	// Webhooks stores webhooks and their delivery logs; nil leaves out their endpoints.
	Webhooks *webhook.Service
	// Replication stores replication peers and keys and reports the feed; nil leaves out its endpoints.
	Replication *replication.Service
	// Apply applies a declarative configuration document (config as code).
	Apply func(ctx context.Context, doc []byte, actor string) (any, error)
	// Tokens returns the current API key lifetime policy.
	Tokens func() iam.TokenPolicy
	// Settings holds the settings admins can change at run time; nil leaves out its endpoints.
	Settings *settings.Store
	Kick     func()
	NodeID   string
	Log      *slog.Logger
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
	mux.HandleFunc("GET /api/v1/repositories/{name}/snippets", a.snippets)
	mux.HandleFunc("GET /api/v1/system/info", a.info)
	mux.HandleFunc("GET /api/v1/formats/{name}", a.describeFormat)
	mux.HandleFunc("POST /api/v1/system/gc", a.gc)
	mux.HandleFunc("POST /api/v1/system/apply", a.apply)
	a.registerAuth(mux)
	a.registerIdentity(mux)
	a.registerSCIM(mux)
	a.registerTokens(mux)
	a.registerAudit(mux)
	a.registerVuln(mux)
	a.registerCleanup(mux)
	a.registerReleases(mux)
	a.registerBuilds(mux)
	a.registerExports(mux)
	a.registerWebhooks(mux)
	a.registerReplication(mux)
	a.registerSystem(mux)
	a.registerSettings(mux)
	a.registerBrowse(mux)
	a.registerRequests(mux)
	mux.HandleFunc("/api/", func(w http.ResponseWriter, _ *http.Request) {
		httpx.JSON(w, http.StatusNotFound, httpx.ErrorBody{Error: "no such API endpoint"})
	})
}

func (a *api) fail(w http.ResponseWriter, err error) { httpx.Error(w, a.Log, err) }

// audit records a successful action by the request's caller.
func (a *api) audit(r *http.Request, action, target string, details map[string]any) {
	a.Auth.Audit(r, action, target, true, details)
}

// admin checks admin rights and writes the error if missing.
func (a *api) admin(w http.ResponseWriter, r *http.Request) bool {
	if err := a.Auth.Admin(r); err != nil {
		a.fail(w, err)
		return false
	}
	return true
}

func decode(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return fmt.Errorf("%w: invalid JSON body: %v", httpx.ErrBadRequest, err) //nolint:errorlint // message only
	}
	return nil
}

// decodeOptional decodes a JSON body into v; an empty body leaves v unchanged.
func decodeOptional(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: invalid JSON body: %v", httpx.ErrBadRequest, err) //nolint:errorlint // message only
	}
	return nil
}

type repoList struct {
	Repositories []any `json:"repositories"`
}

// repoSummary is the view of a repository for callers who may not manage all of it: what they need to use it,
// without its settings. A virtual repository names only the members the caller may read.
type repoSummary struct {
	Name          string              `json:"name"`
	Format        string              `json:"format"`
	Kind          repo.Kind           `json:"kind"`
	Description   string              `json:"description,omitempty"`
	AnonymousRead bool                `json:"anonymousRead"`
	Virtual       *repo.VirtualConfig `json:"virtual,omitempty"`
}

// repoView is rp as the caller may see it: the full configuration for administrators and those who may manage the
// whole repository, a repoSummary otherwise. lookup finds a member by name (nil if there is none).
func (a *api) repoView(r *http.Request, rp *repo.Repository,
	lookup func(name string) (*repo.Repository, error)) (any, error) {
	if a.Auth.AuthorizeEverywhere(r, rp, auth.Manage) == nil {
		return rp, nil
	}
	v := repoSummary{Name: rp.Name, Format: rp.Format, Kind: rp.Kind, Description: rp.Description,
		AnonymousRead: rp.AnonymousRead}
	if rp.Virtual != nil {
		readable := func(name string) (bool, error) {
			m, err := lookup(name)
			if err != nil || m == nil {
				return false, err
			}
			return a.Auth.Authorize(r, m, "", auth.Read) == nil, nil
		}
		vc := &repo.VirtualConfig{Members: []string{}}
		for _, name := range rp.Virtual.Members {
			ok, err := readable(name)
			if err != nil {
				return nil, err
			}
			if ok {
				vc.Members = append(vc.Members, name)
			}
		}
		if d := rp.Virtual.DefaultDeploy; d != "" {
			ok, err := readable(d)
			if err != nil {
				return nil, err
			}
			if ok {
				vc.DefaultDeploy = d
			}
		}
		v.Virtual = vc
	}
	return v, nil
}

func (a *api) listRepos(w http.ResponseWriter, r *http.Request) {
	all, err := a.Repos.List(r.Context())
	if err != nil {
		a.fail(w, err)
		return
	}
	byName := make(map[string]*repo.Repository, len(all))
	for _, rp := range all {
		byName[rp.Name] = rp
	}
	lookup := func(name string) (*repo.Repository, error) { return byName[name], nil }
	visible := make([]any, 0, len(all))
	for _, rp := range all {
		if a.Auth.Authorize(r, rp, "", auth.Read) != nil {
			continue
		}
		v, err := a.repoView(r, rp, lookup)
		if err != nil {
			a.fail(w, err)
			return
		}
		visible = append(visible, v)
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
	a.audit(r, "repository.create", out.Name, map[string]any{"format": out.Format, "kind": out.Kind})
	w.Header().Set("Location", "/api/v1/repositories/"+out.Name)
	httpx.JSON(w, http.StatusCreated, out)
}

func (a *api) getRepo(w http.ResponseWriter, r *http.Request) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, "", auth.Read)
	}
	var v any
	if err == nil {
		v, err = a.repoView(r, rp, func(name string) (*repo.Repository, error) {
			m, err := a.Repos.Get(r.Context(), name)
			if errors.Is(err, repo.ErrNotFound) {
				return nil, nil
			}
			return m, err
		})
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, v)
}

// snippets returns the client configuration of a repository's Set me up page, made for the server URL users reach
// (the origin parameter, as the portal's address bar shows it).
func (a *api) snippets(w http.ResponseWriter, r *http.Request) {
	rp, err := a.Repos.Get(r.Context(), r.PathValue("name"))
	if err == nil {
		err = a.Auth.Authorize(r, rp, "", auth.Read)
	}
	var origin string
	if err == nil {
		origin, err = snippetOrigin(r.URL.Query().Get("origin"))
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	httpx.JSON(w, http.StatusOK, struct {
		URL      string           `json:"url"`
		Snippets []format.Snippet `json:"snippets"`
	}{format.ClientURL(rp, origin), format.Snippets(rp, origin)})
}

// snippetOrigin checks an origin: an http or https URL with a host and nothing after it. It returns it with its
// scheme and host in lower case.
func snippetOrigin(s string) (string, error) {
	u, err := url.Parse(s)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil ||
		u.Path != "" || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" {
		return "", fmt.Errorf("%w: origin must be the server URL users reach, such as https://registry.example.org",
			httpx.ErrBadRequest)
	}
	return strings.ToLower(u.Scheme + "://" + u.Host), nil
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
	a.audit(r, "repository.update", name, nil)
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
	a.audit(r, "repository.delete", name, nil)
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
		err = a.Auth.Authorize(r, rp, "", auth.Read)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	p, err := a.Auth.Principal(r)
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
	out := artifactList{Artifacts: []*artifact.Artifact{}}
	if len(list) > limit {
		out.Next = list[limit-1].Path
		list = list[:limit]
	}
	// Path-limited permission targets hide the paths the caller may not read.
	for _, art := range list {
		ok, err := a.Auth.Allowed(r.Context(), p, rp, art.Path, auth.Read)
		if err != nil {
			a.fail(w, err)
			return
		}
		if ok {
			out.Artifacts = append(out.Artifacts, forCaller(p, art))
		}
	}
	httpx.JSON(w, http.StatusOK, out)
}

// forCaller hides who uploaded an artifact from anonymous callers: a user name is not public information, even in
// a repository with anonymous read.
func forCaller(p *auth.Principal, art *artifact.Artifact) *artifact.Artifact {
	if p.Anonymous() && art.UploadedBy != "" {
		c := *art
		c.UploadedBy = ""
		return &c
	}
	return art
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

// describeFormat returns a format's descriptor: how the portal uploads to its repositories, and the OSV ecosystems
// of its packages. Formats are public knowledge (system info lists them), so it needs no sign-in.
func (a *api) describeFormat(w http.ResponseWriter, r *http.Request) {
	d, ok := format.Describe(r.PathValue("name"))
	if !ok {
		httpx.JSON(w, http.StatusNotFound, httpx.ErrorBody{Error: "no such format"})
		return
	}
	httpx.JSON(w, http.StatusOK, d)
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
	a.audit(r, "system.gc", "", nil)
	httpx.JSON(w, http.StatusAccepted, gcResponse{Queued: queued, JobID: id})
}
