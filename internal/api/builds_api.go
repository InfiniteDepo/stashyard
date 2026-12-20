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
	"strings"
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

// repoCache looks repositories up by name once per request.
type repoCache struct {
	a  *api
	r  *http.Request
	by map[string]*repo.Repository
}

func (a *api) repoCache(r *http.Request) *repoCache {
	return &repoCache{a: a, r: r, by: map[string]*repo.Repository{}}
}

func (c *repoCache) get(name string) (*repo.Repository, error) {
	if rp, ok := c.by[name]; ok {
		return rp, nil
	}
	rp, err := c.a.Repos.Get(c.r.Context(), name)
	if err != nil {
		return nil, err
	}
	c.by[name] = rp
	return rp, nil
}

// artifactRepo returns the repository of a build's artifact. The build was read in one snapshot, so it exists
// unless it was deleted since (which a build's pins prevent): then the build changed meanwhile.
func (c *repoCache) artifactRepo(name string) (*repo.Repository, error) {
	rp, err := c.get(name)
	if errors.Is(err, repo.ErrNotFound) {
		return nil, fmt.Errorf("%w: the build changed meanwhile; try again", httpx.ErrConflict)
	}
	return rp, err
}

// mayReadBuild checks that the caller may read every artifact of the build, whose artifacts are loaded; a build
// without artifacts is for its creator and administrators. Listings use buildLister instead.
func (a *api) mayReadBuild(r *http.Request, b *builds.Build, c *repoCache) error {
	if len(b.Artifacts) == 0 {
		return a.creatorOrAdmin(r, b)
	}
	return a.authorizeArtifacts(r, b, c, auth.Read)
}

// expectedPins returns the build's artifacts as the caller authorizes a change against them: the store refuses
// the change if the build holds others by the time it runs.
func expectedPins(b *builds.Build, c *repoCache) ([]builds.Pin, error) {
	out := make([]builds.Pin, 0, len(b.Artifacts))
	for _, it := range b.Artifacts {
		rp, err := c.artifactRepo(it.Repository)
		if err != nil {
			return nil, err
		}
		out = append(out, builds.Pin{RepositoryID: rp.ID, Repository: rp.Name, Path: it.Path, Digest: it.Digest})
	}
	return out, nil
}

// authorizeArtifacts checks action on each artifact of the build.
func (a *api) authorizeArtifacts(r *http.Request, b *builds.Build, c *repoCache, action auth.Action) error {
	for _, it := range b.Artifacts {
		rp, err := c.artifactRepo(it.Repository)
		if err == nil {
			err = a.Auth.Authorize(r, rp, it.Path, action)
		}
		if err != nil {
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

// mayChangeBuild checks that the caller may add to or close the build: its creator, an administrator, or anyone who
// may deploy to every artifact it already holds (such as the CI job of another run, or the team owning the
// repositories when someone else recorded the build number first).
func (a *api) mayChangeBuild(r *http.Request, b *builds.Build, c *repoCache) error {
	err := a.creatorOrAdmin(r, b)
	if err == nil || !errors.Is(err, auth.ErrForbidden) || len(b.Artifacts) == 0 {
		return err
	}
	if a.authorizeArtifacts(r, b, c, auth.Deploy) == nil {
		return nil
	}
	return fmt.Errorf("%w: only %s, who recorded the build, an administrator, or someone who may deploy to all of its "+
		"artifacts may change it", auth.ErrForbidden, b.CreatedBy)
}

// hidePrivateTargets removes the promotions to repositories the caller may not read from what it is shown.
func (a *api) hidePrivateTargets(r *http.Request, b *builds.Build, c *repoCache) {
	visible := func(target string) bool {
		rp, err := c.get(target)
		if err != nil {
			return a.Auth.Admin(r) == nil
		}
		return a.Auth.Authorize(r, rp, "", auth.Read) == nil
	}
	for t := range b.Statuses {
		if !visible(t) {
			delete(b.Statuses, t)
		}
	}
	if len(b.Statuses) == 0 {
		b.Statuses = nil
	}
	if b.Promotions != nil {
		b.Promotions = slices.DeleteFunc(b.Promotions, func(p builds.Promotion) bool { return !visible(p.Target) })
	}
}

// readableBuild loads the build in the path if the caller may read it.
func (a *api) readableBuild(w http.ResponseWriter, r *http.Request) (*builds.Build, *repoCache, bool) {
	c := a.repoCache(r)
	name, number := r.PathValue("name"), r.PathValue("number")
	// Hidden equals missing (ADR 0022): a build name the caller may not read answers as a missing build does, and
	// before any lookup, so the answer and the work are the same whether or not such a build exists.
	var b *builds.Build
	err := a.Auth.AuthorizeBuild(r, name, auth.Read)
	if errors.Is(err, auth.ErrForbidden) {
		err = builds.NotFound(name, number)
	}
	if err == nil {
		b, err = a.Builds.Get(r.Context(), name, number)
	}
	if err == nil {
		err = a.mayReadBuild(r, b, c)
	}
	if err != nil {
		a.fail(w, err)
		return nil, nil, false
	}
	return b, c, true
}

// buildFor loads the build in the path if the caller may read it and perform action on its name; the permissions
// on its artifacts are checked by each handler.
func (a *api) buildFor(w http.ResponseWriter, r *http.Request, action auth.Action) (*builds.Build, *repoCache, bool) {
	b, c, ok := a.readableBuild(w, r)
	if !ok {
		return nil, nil, false
	}
	if err := a.Auth.AuthorizeBuild(r, b.Name, action); err != nil {
		a.fail(w, err)
		return nil, nil, false
	}
	return b, c, true
}

// show writes a build as the caller may see it.
func (a *api) show(w http.ResponseWriter, r *http.Request, status int, b *builds.Build, c *repoCache) {
	a.hidePrivateTargets(r, b, c)
	httpx.JSON(w, status, b)
}

type buildList struct {
	Builds []*builds.Build `json:"builds"`
	// Next, if set, is the before value for the next page.
	Next string `json:"next,omitempty"`
}

// listBuilds lists the builds the caller may read, newest first, a page at a time.
func (a *api) listBuilds(w http.ResponseWriter, r *http.Request) {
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
	var before int64
	if s := q.Get("before"); s != "" {
		n, err := strconv.ParseInt(s, 10, 64)
		if err != nil || n < 1 {
			a.fail(w, fmt.Errorf("%w: before must be a positive integer from a previous page's next", httpx.ErrBadRequest))
			return
		}
		before = n
	}
	p, err := a.Auth.Principal(r)
	if err != nil {
		a.fail(w, err)
		return
	}
	named := func(name string) (bool, error) { return a.Auth.BuildAllowed(r.Context(), p, name, auth.Read) }
	name := q.Get("name")
	if name != "" {
		// A name the caller may not read lists as one without builds, with no lookup.
		if ok, err := named(name); err != nil || !ok {
			if err != nil {
				a.fail(w, err)
			} else {
				httpx.JSON(w, http.StatusOK, buildList{Builds: []*builds.Build{}})
			}
			return
		}
	}
	c := a.repoCache(r)
	l := &buildLister{
		src:   a.Builds,
		named: named,
		access: func(name string) (access, error) {
			rp, err := c.get(name)
			switch {
			case errors.Is(err, repo.ErrNotFound):
				return nowhere, nil // deleted meanwhile: the build is not listed
			case err != nil:
				return nowhere, err
			case a.Auth.AuthorizeEverywhere(r, rp, auth.Read) == nil:
				return everywhere, nil
			case a.Auth.Authorize(r, rp, "", auth.Read) == nil: // some paths
				return partly, nil
			}
			return nowhere, nil
		},
		read: func(name, path string) bool {
			rp, err := c.get(name)
			return err == nil && a.Auth.Authorize(r, rp, path, auth.Read) == nil
		},
		empty: func(b *builds.Build) bool { return a.creatorOrAdmin(r, b) == nil },
	}
	found, next, err := l.list(r.Context(), name, before, limit)
	if err != nil {
		a.fail(w, err)
		return
	}
	out := buildList{Builds: found}
	for _, b := range found {
		a.hidePrivateTargets(r, b, c)
	}
	if next != 0 {
		out.Next = strconv.FormatInt(next, 10)
	}
	httpx.JSON(w, http.StatusOK, out)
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

// existsError is the conflict recording a build that exists answers: it names who recorded the build and how to go
// on. An existing build is never replaced: recording cannot take a build, or the protection of its artifacts, away
// from anyone.
func (a *api) existsError(r *http.Request, old *builds.Build) error {
	id := old.Name + " #" + old.Number
	if old.Closed {
		return fmt.Errorf("%w: build %s exists, recorded by %s and closed; use another number, or ask an administrator "+
			"or someone with manage on its artifacts to delete it", builds.ErrExists, id, old.CreatedBy)
	}
	if a.mayChangeBuild(r, old, a.repoCache(r)) == nil {
		return fmt.Errorf("%w: build %s exists, recorded by %s and still open; add to it (POST "+
			"/api/v1/builds/%s/%s/artifacts, stashyard build add) and close it", builds.ErrExists, id, old.CreatedBy,
			old.Name, old.Number)
	}
	return fmt.Errorf("%w: build %s exists, recorded by %s and still open; use another number, or ask %s, an "+
		"administrator, or someone who may deploy all of its artifacts to close it (an administrator or someone with "+
		"manage on its artifacts may delete it)", builds.ErrExists, id, old.CreatedBy, old.CreatedBy)
}

// recordBuild records a build. Any signed-in user may, with deploy on the build name and on each artifact it names; a build must name at
// least one artifact (administrators excepted), so a build number cannot be taken without deploying anything.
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
	err := b.Validate()
	if err == nil {
		// Before any lookup: the answer says nothing about which builds of the name exist.
		err = a.Auth.AuthorizeBuild(r, b.Name, auth.Deploy)
	}
	if err == nil && len(req.Artifacts) == 0 && a.Auth.Admin(r) != nil {
		err = fmt.Errorf("%w: a build names at least one artifact it produced", httpx.ErrBadRequest)
	}
	if err == nil && len(req.Dependencies) > builds.MaxDependencies {
		err = fmt.Errorf("%w: a build holds at most %d dependencies", httpx.ErrBadRequest, builds.MaxDependencies)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	pins, err := a.pins(r, req.Artifacts)
	if err != nil {
		a.fail(w, err)
		return
	}
	out, err := a.Builds.Create(r.Context(), b, a.Auth.Actor(r), pins, req.Dependencies, req.Close)
	if errors.Is(err, builds.ErrExists) {
		// Say who recorded it and how to go on.
		if old, gerr := a.Builds.Get(r.Context(), b.Name, b.Number); gerr == nil {
			err = a.existsError(r, old)
		}
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "build.record", out.Name+"/"+out.Number, map[string]any{"artifacts": out.Count,
		"dependencies": len(out.Dependencies), "closed": out.Closed})
	httpx.JSON(w, http.StatusCreated, out)
}

func (a *api) getBuild(w http.ResponseWriter, r *http.Request) {
	if b, c, ok := a.readableBuild(w, r); ok {
		a.show(w, r, http.StatusOK, b, c)
	}
}

// addToBuild adds artifacts and dependencies to an open build (see mayChangeBuild), with deploy on the build name
// and on each new artifact.
func (a *api) addToBuild(w http.ResponseWriter, r *http.Request) {
	b, c, ok := a.buildFor(w, r, auth.Deploy)
	if !ok {
		return
	}
	if err := a.mayChangeBuild(r, b, c); err != nil {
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
	a.show(w, r, http.StatusOK, out, c)
}

// closeBuild closes a build (see mayChangeBuild), with deploy on the build name.
func (a *api) closeBuild(w http.ResponseWriter, r *http.Request) {
	b, c, ok := a.buildFor(w, r, auth.Deploy)
	if !ok {
		return
	}
	if err := a.mayChangeBuild(r, b, c); err != nil {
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
	a.show(w, r, http.StatusOK, out, c)
}

type promoteRequest struct {
	Target  string `json:"target"`
	Status  string `json:"status"`
	Mode    string `json:"mode"`
	Comment string `json:"comment"`
}

// promoteBuild copies or moves a closed build's artifacts to a local repository of their format. The caller needs
// annotate on the build name, read on the artifacts, deploy on the target (on each artifact's path in it), and for a move delete on the
// sources. The store refuses the promotion if the build's artifacts changed after these checks.
func (a *api) promoteBuild(w http.ResponseWriter, r *http.Request) {
	b, c, ok := a.buildFor(w, r, auth.Annotate)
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
	if err == nil {
		err = a.Auth.Authorize(r, target, "", auth.Deploy)
	}
	switch {
	case err != nil:
	case target.Kind != repo.Local:
		err = fmt.Errorf("%w: promote to a local repository; %s is %s", httpx.ErrBadRequest, target.Name, target.Kind)
	case !repo.HasFeature(target.Format, repo.FeaturePromotion):
		// Promotion copies stored files; formats whose clients also need server-side state changed (npm dist-tags,
		// image tags and manifests, Maven metadata, package indexes) do not register repo.FeaturePromotion until
		// promotion knows how to update it.
		err = fmt.Errorf("%w: promotion copies stored files only, which is not enough for %s repositories (their "+
			"tags, metadata or indexes would not follow); promotion supports %s", httpx.ErrBadRequest, target.Format,
			strings.Join(repo.FormatsWith(repo.FeaturePromotion), ", "))
	}
	expect := make([]builds.Pin, 0, len(b.Artifacts))
	for _, it := range b.Artifacts {
		if err != nil {
			break
		}
		var src *repo.Repository
		if src, err = c.artifactRepo(it.Repository); err != nil {
			break
		}
		expect = append(expect, builds.Pin{RepositoryID: src.ID, Repository: src.Name, Path: it.Path, Digest: it.Digest})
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
	res, err := a.Builds.Promote(r.Context(), b.Name, b.Number, expect, builds.Target{ID: target.ID, Name: target.Name},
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

// deleteBuild deletes a build, lifting its protection: the caller needs delete on the build name and manage on
// each artifact (the build's creator or an administrator for a build without artifacts).
func (a *api) deleteBuild(w http.ResponseWriter, r *http.Request) {
	b, c, ok := a.buildFor(w, r, auth.Delete)
	if !ok {
		return
	}
	var err error
	if len(b.Artifacts) == 0 {
		err = a.creatorOrAdmin(r, b)
	} else {
		err = a.authorizeArtifacts(r, b, c, auth.Manage)
	}
	var expect []builds.Pin
	if err == nil {
		expect, err = expectedPins(b, c)
	}
	if err == nil {
		err = a.Builds.Delete(r.Context(), b.Name, b.Number, expect)
	}
	if err != nil {
		a.fail(w, err)
		return
	}
	a.audit(r, "build.delete", b.Name+"/"+b.Number, map[string]any{"artifacts": b.Count})
	w.WriteHeader(http.StatusNoContent)
}
