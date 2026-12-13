// SPDX-License-Identifier: Apache-2.0

// Package swift serves Swift package registries (the Swift Package Registry service, SE-0292, API version 1):
//
//	GET    /swift/<repo>/<scope>/<name>                          a package's releases
//	GET    /swift/<repo>/<scope>/<name>/<version>                a release's metadata (with the archive's checksum)
//	GET    /swift/<repo>/<scope>/<name>/<version>/Package.swift  its manifest (?swift-version= for an alternative)
//	GET    /swift/<repo>/<scope>/<name>/<version>.zip            its source archive
//	PUT    /swift/<repo>/<scope>/<name>/<version>                publish (multipart: source-archive, metadata)
//	DELETE /swift/<repo>/<scope>/<name>/<version>                delete a release (local)
//	GET    /swift/<repo>/identifiers?url=<repository URL>        package identifiers for a source repository
//	POST   /swift/<repo>/login                                   swift package-registry login (also POST /swift/<repo>)
//
// Scopes and names are case-insensitive and stored lowercase.
package swift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Name is the format identifier.
const Name = "swift"

// dirMeta holds a remote's cached registry documents and tag lists.
const dirMeta = "_swift"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// scopeRE is a package scope: alphanumerics and inner single hyphens, at most 39 characters (as GitHub
	// account names). Scopes never start with "_", so they never clash with the metadata folder.
	scopeRE = regexp.MustCompile(`^[a-z0-9](?:-?[a-z0-9]){0,38}$`)
	// nameRE is a package name: alphanumerics, hyphens and underscores, starting with an alphanumeric, at most 100.
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)
	// versionRE is a semantic version.
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
	// acceptRE finds the API version an Accept header asks for.
	acceptRE = regexp.MustCompile(`application/vnd\.swift\.registry\.v([0-9]+)`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show archives, not cached registry documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached documents are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a package's versions per folder: a release's package URL names the source repository its
	// uploader gives, so its folder (<scope>/<name>) keeps one package's releases from counting against another's.
	cleanup.RegisterScope("swift", cleanup.FolderScope)
}

type handler struct {
	svc *format.Services
}

// pkg is a package identity: scope and name, lowercase.
type pkg struct{ scope, name string }

func (p pkg) id() string   { return p.scope + "." + p.name }
func (p pkg) path() string { return p.scope + "/" + p.name }

func archivePath(p pkg, version string) string { return p.path() + "/" + version + ".zip" }

// purlOf is a release's package URL. OSV's SwiftURL ecosystem names packages by their source repository
// (github.com/apple/swift-log), so a release whose metadata names one (a GitHub remote's always do) is named by
// it; others by scope and name.
func purlOf(p pkg, version string, metadata json.RawMessage) string {
	var m struct {
		RepositoryURLs []string `json:"repositoryURLs"`
	}
	if json.Unmarshal(metadata, &m) == nil && len(m.RepositoryURLs) > 0 {
		if u := normalizeRepoURL(m.RepositoryURLs[0]); strings.Count(u, "/") == 2 && !strings.ContainsAny(u, "?#@: ") {
			return "pkg:swift/" + u + "@" + version
		}
	}
	return "pkg:swift/" + p.scope + "/" + p.name + "@" + version
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Content-Version", "1")
	repoName, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if m := acceptRE.FindStringSubmatch(r.Header.Get("Accept")); m != nil && m[1] != "1" {
		h.problem(w, http.StatusUnsupportedMediaType, "this registry speaks API version 1")
		return
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	segs := strings.Split(rest, "/")
	for i := range segs {
		segs[i] = strings.ToLower(segs[i])
	}
	switch {
	case (rest == "login" || rest == "") && r.Method == http.MethodPost: // SwiftPM posts to the URL login is given
		h.login(w, r, rp)
		return
	case rest == "identifiers" && get:
		h.identifiers(w, r, rp)
		return
	case len(segs) == 2 && get:
		if p, ok := parsePkg(segs[0], strings.TrimSuffix(segs[1], ".json")); ok {
			h.releases(w, r, rp, p)
			return
		}
	case len(segs) == 3:
		p, ok := parsePkg(segs[0], segs[1])
		if !ok {
			break
		}
		if v, zip := strings.CutSuffix(rest[strings.LastIndex(rest, "/")+1:], ".zip"); zip && get && versionRE.MatchString(v) {
			h.download(w, r, rp, p, v)
			return
		}
		v := strings.TrimSuffix(rest[strings.LastIndex(rest, "/")+1:], ".json")
		if !versionRE.MatchString(v) {
			break
		}
		switch {
		case get:
			h.release(w, r, rp, p, v)
		case r.Method == http.MethodPut:
			h.publish(w, r, rp, p, v)
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, p, v)
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
		return
	case len(segs) == 4 && segs[3] == "package.swift" && get:
		v := strings.Split(rest, "/")[2]
		if p, ok := parsePkg(segs[0], segs[1]); ok && versionRE.MatchString(v) {
			h.manifest(w, r, rp, p, v)
			return
		}
	}
	h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
}

// parseID reads a package identifier, scope.name.
func parseID(id string) (pkg, bool) {
	scope, name, ok := strings.Cut(id, ".")
	if !ok {
		return pkg{}, false
	}
	return parsePkg(scope, name)
}

func parsePkg(scope, name string) (pkg, bool) {
	scope, name = strings.ToLower(scope), strings.ToLower(name)
	return pkg{scope, name}, scopeRE.MatchString(scope) && nameRE.MatchString(name)
}

// login answers swift package-registry login, which checks the credentials it is given.
func (h *handler) login(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in with an API key", auth.ErrUnauthenticated))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

func (h *handler) baseURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// readable reports whether the caller may read p in every repository of chain.
func (h *handler) readable(r *http.Request, chain []*repo.Repository, p string) bool {
	for _, x := range chain {
		if !h.readsEverything(r, x) && h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
			return false
		}
	}
	return true
}

// problem writes an error as the registry API's problem details.
func (h *handler) problem(w http.ResponseWriter, status int, detail string) {
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	w.Header().Set("Content-Type", "application/problem+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = jsonEncode(w, map[string]any{"status": status, "detail": detail})
}

func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	msg := err.Error()
	if status == http.StatusInternalServerError {
		h.svc.Log.Error("request failed", "err", err)
		msg = "internal error"
	}
	h.problem(w, status, msg)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// allMembers returns the swift members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

// protectMetadata keeps a remote's cached documents whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
