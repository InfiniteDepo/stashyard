// SPDX-License-Identifier: Apache-2.0

package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/builds"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// maxBuildBody bounds build info bodies, which may list thousands of artifacts and dependencies.
const maxBuildBody = 16 << 20

func (a *api) registerBuilds(mux *http.ServeMux) {
	if a.Builds == nil {
		return
	}
	mux.HandleFunc("GET /api/v1/builds", a.listBuilds)
	mux.HandleFunc("POST /api/v1/builds", a.recordBuild)
	mux.HandleFunc("GET /api/v1/builds/{name}/{number}", a.getBuild)
	mux.HandleFunc("DELETE /api/v1/builds/{name}/{number}", a.deleteBuild)
	mux.HandleFunc("POST /api/v1/builds/{name}/{number}/artifacts", a.addToBuild)
	mux.HandleFunc("POST /api/v1/builds/{name}/{number}/close", a.closeBuild)
	mux.HandleFunc("POST /api/v1/builds/{name}/{number}/promote", a.promoteBuild)
}

type buildArtifact struct {
	Repository string `json:"repository"`
	Path       string `json:"path"`
	// Digest, if set, is the content the artifact must hold (sha256:<hex>).
	Digest string `json:"digest"`
}

type buildContents struct {
	Artifacts    []buildArtifact     `json:"artifacts"`
	Dependencies []builds.Dependency `json:"dependencies"`
}

type buildRequest struct {
	Name        string            `json:"name"`
	Number      string            `json:"number"`
	VCSRevision string            `json:"vcsRevision"`
	VCSURL      string            `json:"vcsUrl"`
	CIURL       string            `json:"ciUrl"`
	StartedAt   *time.Time        `json:"startedAt"`
	FinishedAt  *time.Time        `json:"finishedAt"`
	Properties  map[string]string `json:"properties"`
	// Close closes the build at once: nothing can be added later.
	Close bool `json:"close"`
	buildContents
}

func decodeBuild(r *http.Request, v any) error {
	dec := json.NewDecoder(http.MaxBytesReader(nil, r.Body, maxBuildBody))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: invalid JSON body: %v", httpx.ErrBadRequest, err) //nolint:errorlint // message only
	}
	return nil
}

// buildRepos returns the repositories of a build's artifacts, by name.
func (a *api) buildRepos(r *http.Request, b *builds.Build) (map[string]*repo.Repository, error) {
	out := map[string]*repo.Repository{}
	for _, name := range b.Repositories {
		rp, err := a.Repos.Get(r.Context(), name)
		if err != nil {
			return nil, err
		}
		out[name] = rp
	}
	return out, nil
}

// mayReadBuild checks that the caller may read every artifact of the build; a build without artifacts is for its
// creator and administrators.
func (a *api) mayReadBuild(r *http.Request, b *builds.Build) error {
	repos, err := a.buildRepos(r, b)
	if err != nil {
		return err
	}
	if len(b.Artifacts) == 0 && b.Count == 0 {
		return a.creatorOrAdmin(r, b)
	}
	if b.Artifacts == nil { // a listing: repository-wide read
		for _, rp := range repos {
			if err := a.Auth.Authorize(r, rp, "", auth.Read); err != nil {
				return err
			}
		}
		return nil
	}
	return a.authorizeArtifacts(r, b, repos, auth.Read)
}

// authorizeArtifacts checks action on each artifact of the build.
func (a *api) authorizeArtifacts(r *http.Request, b *builds.Build, repos map[string]*repo.Repository, action auth.Action) error {
	for _, it := range b.Artifacts {
		if err := a.Auth.Authorize(r, repos[it.Repository], it.Path, action); err != nil {
			return err
		}
	}
	return nil
}

// creatorOrAdmin checks that the caller recorded the build or is an administrator.
func (a *api) creatorOrAdmin(r *http.Request, b *builds.Build) error {
	if _, err := a.Auth.Authenticated(r); err != nil {
		return err
	}
	if a.Auth.Actor(r) == b.CreatedBy || a.Auth.Admin(r) == nil {
		return nil
	}
	return fmt.Errorf("%w: only %s, who recorded the build, or an administrator may change it", auth.ErrForbidden, b.CreatedBy)
}

// readableBuild loads the build in the path if the caller may read it.
func (a *api) readableBuild(w http.ResponseWriter, r *http.Request) (*builds.Build, bool) {
	b, err := a.Builds.Get(r.Context(), r.PathValue("name"), r.PathValue("number"))
	if err == nil {
		err = a.mayReadBuild(r, b)
	}
	if err != nil {
		a.fail(w, err)
		return nil, false
	}
	return b, true
}

type buildList struct {
	Builds []*builds.Build `json:"builds"`
}

// listBuilds lists the builds the caller may read, newest first.
func (a *api) listBuilds(w http.ResponseWriter, r *http.Request) {
	limit := 100
	if s := r.URL.Query().Get("limit"); s != "" {
		n, err := strconv.Atoi(s)
		if err != nil || n < 1 || n > 1000 {
			a.fail(w, fmt.Errorf("%w: limit must be 1-1000", httpx.ErrBadRequest))
			return
		}
		limit = n
	}
	all, err := a.Builds.List(r.Context(), r.URL.Query().Get("name"), limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := make([]*builds.Build, 0, len(all))
	for _, b := range all {
		err := a.mayReadBuild(r, b)
		if err == nil {
			out = append(out, b)
			continue
		}
		if httpx.Status(err) >= 500 {
			a.fail(w, err)
			return
		}
	}
	httpx.JSON(w, http.StatusOK, buildList{Builds: out})
}

// pins resolves the artifacts of a request in their repositories, checking that the caller may deploy to each
// path: a build protects what it produced, which its deployer may pin.
func (a *api) pins(r *http.Request, items []buildArtifact) ([]builds.Pin, error) {
	if len(items) > builds.MaxArtifacts {
		return nil, fmt.Errorf("%w: a build holds at most %d artifacts", httpx.ErrBadRequest, builds.MaxArtifacts)
	}
	repos := map[string]*repo.Repository{}
	paths := map[*repo.Repository][]string{}
	pins := make([]builds.Pin, 0, len(items))
	for _, it := range items {
		if err := artifact.ValidatePath(it.Path); err != nil {
			return nil, err
		}
		rp, ok := repos[it.Repository]
		if !ok {
			var err error
			if rp, err = a.Repos.Get(r.Context(), it.Repository); err != nil {
				return nil, err
			}
			repos[it.Repository] = rp
		}
		if err := a.Auth.Authorize(r, rp, it.Path, auth.Deploy); err != nil {
			return nil, err
		}
		if rp.Kind == repo.Virtual {
			return nil, fmt.Errorf("%w: %s is virtual; name the repository that stores %s", httpx.ErrBadRequest, rp.Name, it.Path)
		}
		pins = append(pins, builds.Pin{RepositoryID: rp.ID, Repository: rp.Name, Path: it.Path, Digest: it.Digest})
		paths[rp] = append(paths[rp], it.Path)
	}
	// Metadata the server generates or refreshes changes under a pin: a build cannot pin it, as a release cannot.
	for rp, ps := range paths {
		maintained, err := cleanup.Maintained(r.Context(), a.Pool, rp, ps)
		if err != nil {
			return nil, err
		}
		if len(maintained) > 0 {
			bad := slices.Sorted(maps.Keys(maintained))
			return nil, fmt.Errorf("%w: %s/%s is metadata the server maintains (%s), not an artifact a build can pin",
				httpx.ErrBadRequest, rp.Name, bad[0], maintained[bad[0]])
		}
	}
	return pins, nil
}

// recordBuild records a build. Any signed-in user may, with deploy on each artifact it names.
func (a *api) recordBuild(w http.ResponseWriter, r *http.Request) {
	if _, err := a.Auth.Authenticated(r); err != nil {
		a.fail(w, err)
		return
	}
	var req buildRequest
	if err := decodeBuild(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	b := &builds.Build{Name: req.Name, Number: req.Number, VCSRevision: req.VCSRevision, VCSURL: req.VCSURL,
		CIURL: req.CIURL, StartedAt: req.StartedAt, FinishedAt: req.FinishedAt, Properties: req.Properties}
	if err := b.Validate(); err != nil {
		a.fail(w, err)
		return
	}
	pins, err := a.pins(r, req.Artifacts)
	if err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.Builds.Create(r.Context(), b, a.Auth.Actor(r), pins, req.Dependencies, req.Close)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "build.record", out.Name+"/"+out.Number, map[string]any{"artifacts": out.Count,
		"dependencies": len(out.Dependencies), "closed": out.Closed})
	httpx.JSON(w, http.StatusCreated, out)
}

func (a *api) getBuild(w http.ResponseWriter, r *http.Request) {
	if b, ok := a.readableBuild(w, r); ok {
		httpx.JSON(w, http.StatusOK, b)
	}
}

// addToBuild adds artifacts and dependencies to an open build: its creator or an administrator may, with deploy on
// each artifact.
func (a *api) addToBuild(w http.ResponseWriter, r *http.Request) {
	b, ok := a.readableBuild(w, r)
	if !ok {
		return
	}
	if err := a.creatorOrAdmin(r, b); err != nil {
		a.fail(w, err)
		return
	}
	var req buildContents
	if err := decodeBuild(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	pins, err := a.pins(r, req.Artifacts)
	if err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.Builds.Add(r.Context(), b.Name, b.Number, pins, req.Dependencies)
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "build.add", b.Name+"/"+b.Number, map[string]any{"artifacts": len(req.Artifacts),
		"dependencies": len(req.Dependencies)})
	httpx.JSON(w, http.StatusOK, out)
}

// closeBuild closes a build: its creator or an administrator may.
func (a *api) closeBuild(w http.ResponseWriter, r *http.Request) {
	b, ok := a.readableBuild(w, r)
	if !ok {
		return
	}
	if err := a.creatorOrAdmin(r, b); err != nil {
		a.fail(w, err)
		return
	}
	var req struct {
		FinishedAt *time.Time `json:"finishedAt"`
	}
	if err := decodeOptional(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.Builds.Close(r.Context(), b.Name, b.Number, req.FinishedAt)
	if err != nil {
		a.fail(w, err)
		return
	}
	if !b.Closed {
		a.audit(r, "build.close", b.Name+"/"+b.Number, nil)
	}
	httpx.JSON(w, http.StatusOK, out)
}

type promoteRequest struct {
	Target  string `json:"target"`
	Status  string `json:"status"`
	Mode    string `json:"mode"`
	Comment string `json:"comment"`
}

// promoteBuild copies or moves a closed build's artifacts to a local repository of their format. The caller needs
// read on the artifacts, deploy on their paths in the target, and for a move delete on the sources.
func (a *api) promoteBuild(w http.ResponseWriter, r *http.Request) {
	b, ok := a.readableBuild(w, r)
	if !ok {
		return
	}
	var req promoteRequest
	if err := decode(r, &req); err != nil {
		a.fail(w, err)
		return
	}
	if req.Mode == "" {
		req.Mode = builds.Copy
	}
	target, err := a.Repos.Get(r.Context(), req.Target)
	if err != nil {
		a.fail(w, err)
		return
	}
	repos, err := a.buildRepos(r, b)
	if err == nil && target.Kind != repo.Local {
		err = fmt.Errorf("%w: promote to a local repository; %s is %s", httpx.ErrBadRequest, target.Name, target.Kind)
	}
	for _, it := range b.Artifacts {
		if err != nil {
			break
		}
		src := repos[it.Repository]
		switch {
		case src.Format != target.Format:
			err = fmt.Errorf("%w: %s/%s is a %s artifact; %s is a %s repository", httpx.ErrBadRequest, src.Name, it.Path,
				src.Format, target.Name, target.Format)
		case src.ID == target.ID:
		default:
			err = a.Auth.Authorize(r, target, it.Path, auth.Deploy)
			if err == nil && req.Mode == builds.Move {
				err = a.Auth.Authorize(r, src, it.Path, auth.Delete)
			}
		}
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	res, err := a.Builds.Promote(r.Context(), b.Name, b.Number, builds.Target{ID: target.ID, Name: target.Name},
		req.Status, req.Mode, req.Comment, a.Auth.Actor(r))
	if err != nil {
		a.fail(w, err)
		return
	}
	status := http.StatusOK
	if res.Created || res.Copied+res.Moved > 0 {
		status = http.StatusCreated
		a.audit(r, "build.promote", b.Name+"/"+b.Number, map[string]any{"target": target.Name, "status": req.Status,
			"mode": req.Mode, "copied": res.Copied, "moved": res.Moved, "unchanged": res.Unchanged})
	}
	httpx.JSON(w, status, res)
}

// deleteBuild deletes a build, lifting its protection: the caller needs manage on each artifact (the build's
// creator or an administrator for a build without artifacts).
func (a *api) deleteBuild(w http.ResponseWriter, r *http.Request) {
	b, ok := a.readableBuild(w, r)
	if !ok {
		return
	}
	repos, err := a.buildRepos(r, b)
	if err == nil {
		if len(b.Artifacts) == 0 {
			err = a.creatorOrAdmin(r, b)
		} else {
			err = a.authorizeArtifacts(r, b, repos, auth.Manage)
		}
	}
	if err == nil {
		err = a.Builds.Delete(r.Context(), b.Name, b.Number)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "build.delete", b.Name+"/"+b.Number, map[string]any{"artifacts": b.Count})
	w.WriteHeader(http.StatusNoContent)
}
