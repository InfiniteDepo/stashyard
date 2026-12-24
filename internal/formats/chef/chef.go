// SPDX-License-Identifier: Apache-2.0

// Package chef serves Chef cookbooks through the part of the Supermarket API that Berkshelf (berks install) and
// knife supermarket use, with a Supermarket URL of /chef/<repo>:
//
//	GET    /chef/<repo>/universe                                       every cookbook version, as Berkshelf reads it
//	GET    /chef/<repo>/api/v1/universe                                the same
//	GET    /chef/<repo>/api/v1/cookbooks                               cookbooks, by name (paged: start, items)
//	GET    /chef/<repo>/api/v1/search?q=<query>                        cookbooks whose name or description matches
//	GET    /chef/<repo>/api/v1/cookbooks/<name>                        a cookbook: its versions and latest_version
//	GET    /chef/<repo>/api/v1/cookbooks/<name>/versions/<v>           a version: its file URL and dependencies
//	GET    /chef/<repo>/api/v1/cookbooks/<name>/versions/<v>/download  a version's tarball
//	POST   /chef/<repo>/api/v1/cookbooks                               share a cookbook (multipart "tarball" and
//	                                                                   "cookbook", as knife sends it, or the file)
//	DELETE /chef/<repo>/api/v1/cookbooks/<name>                        unshare a cookbook: every version (local)
//	DELETE /chef/<repo>/api/v1/cookbooks/<name>/versions/<v>           delete a version (local)
//
// A version in a path is written 1.2.3 or, as Berkshelf and knife write it, 1_2_3. Cookbook names are compared
// without regard to case, as the Supermarket does: every path, cache key and check uses the lowercase name.
// Versions are Chef versions (1.2 or 1.2.3), stored and served as 1.2.0 and 1.2.3.
//
// Credentials: the usual Authorization header (Basic, as knife sends a Supermarket URL's user and password, or
// Bearer), or X-JFrog-Art-Api, which Berkshelf sends an artifactory source's api_key in, taken as a bearer token.
// The X-Ops-* headers knife signs its requests with are not checked.
//
// Storage layout:
//
//	<name>/<name>-<version>.tgz   a version's tarball (shared, or a remote's cached copy)
//	_chef/remote/universe.json    a remote's cached universe
package chef

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strconv"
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
const Name = "chef"

// dirMeta holds a remote's cached documents. Cookbook names start with a letter or digit, so none is stored there.
const dirMeta = "_chef"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// nameRE is a cookbook name as the Supermarket accepts it (word characters and "-"), starting with a letter or
	// digit, lowercased.
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,99}$`)
	// versionRE is a Chef version: two or three numbers.
	versionRE = regexp.MustCompile(`^([0-9]{1,9})\.([0-9]{1,9})(?:\.([0-9]{1,9}))?$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show cookbook tarballs, not a remote's cached documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached documents are not cookbooks: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a cookbook's newest versions per folder, which names the cookbook.
	cleanup.RegisterScope(Name, cleanup.DistroScope)
}

type handler struct {
	svc      *format.Services
	universe universeMemo
}

// parseName reads a cookbook name, lowercased: the Supermarket ignores its case.
func parseName(s string) (string, bool) {
	n := strings.ToLower(s)
	return n, nameRE.MatchString(n)
}

// canonicalVersion reads a Chef version, 1.2 or 1.2.3 (or 1_2_3, as clients write it in paths), as 1.2.0 or 1.2.3:
// Chef reads 1.2 and 1.02.0 as 1.2.0 too.
func canonicalVersion(s string) (string, bool) {
	m := versionRE.FindStringSubmatch(strings.ReplaceAll(s, "_", "."))
	if m == nil {
		return "", false
	}
	if m[3] == "" {
		m[3] = "0"
	}
	var out [3]string
	for i, p := range m[1:] {
		n, err := strconv.Atoi(p)
		if err != nil {
			return "", false
		}
		out[i] = strconv.Itoa(n)
	}
	return out[0] + "." + out[1] + "." + out[2], true
}

func filename(name, version string) string { return name + "-" + version + ".tgz" }

// archivePath is where a version's tarball is stored, and the path permissions apply to.
func archivePath(name, version string) string { return name + "/" + filename(name, version) }

func purl(name, version string) string { return "pkg:chef/" + name + "@" + version }

// parseArchivePath reads <name>/<name>-<version>.tgz.
func parseArchivePath(p string) (string, string, bool) {
	name, file, ok := strings.Cut(p, "/")
	if !ok || !nameRE.MatchString(name) {
		return "", "", false
	}
	v, ok := strings.CutPrefix(file, name+"-")
	if !ok {
		return "", "", false
	}
	v, ok = strings.CutSuffix(v, ".tgz")
	if c, valid := canonicalVersion(v); !ok || !valid || c != v {
		return "", "", false
	}
	return name, v, true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Berkshelf sends an artifactory source's api_key as X-JFrog-Art-Api: a Stashyard API key, taken as a bearer
	// token when the request carries no other credentials.
	if k := strings.TrimSpace(r.Header.Get("X-JFrog-Art-Api")); k != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+k)
	}
	r.Header.Del("X-JFrog-Art-Api")
	repoName, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.Path, "/"), "/")
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	if len(segs) >= 2 && segs[0] == "api" && segs[1] == "v1" {
		segs = segs[2:]
	} else if len(segs) != 1 || segs[0] != "universe" {
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		return
	}
	onlyGet := func(fn func()) {
		if !get {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		fn()
	}
	switch {
	case len(segs) == 1 && segs[0] == "universe":
		onlyGet(func() { h.serveUniverse(w, r, rp) })
	case len(segs) == 1 && segs[0] == "search":
		onlyGet(func() { h.list(w, r, rp, r.URL.Query().Get("q")) })
	case len(segs) == 1 && segs[0] == "cookbooks" && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case len(segs) == 1 && segs[0] == "cookbooks":
		onlyGet(func() { h.list(w, r, rp, "") })
	case len(segs) >= 2 && segs[0] == "cookbooks":
		name, ok := parseName(segs[1])
		if !ok {
			h.fail(w, fmt.Errorf("%w: cookbook %s", artifact.ErrNotFound, segs[1]))
			return
		}
		h.cookbookRoute(w, r, rp, name, segs[2:], get)
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// cookbookRoute serves the paths under api/v1/cookbooks/<name>.
func (h *handler) cookbookRoute(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string, segs []string, get bool) {
	switch {
	case len(segs) == 0 && r.Method == http.MethodDelete:
		h.unshare(w, r, rp, name)
	case len(segs) == 0 && get:
		h.cookbook(w, r, rp, name)
	case len(segs) == 0:
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
	case (len(segs) == 2 || len(segs) == 3 && segs[2] == "download") && segs[0] == "versions":
		version, latest := segs[1], segs[1] == "latest"
		if !latest {
			var ok bool
			if version, ok = canonicalVersion(segs[1]); !ok {
				h.fail(w, fmt.Errorf("%w: version %s", artifact.ErrNotFound, segs[1]))
				return
			}
		}
		switch {
		case len(segs) == 2 && r.Method == http.MethodDelete && !latest:
			h.delete(w, r, rp, name, version)
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		case len(segs) == 2:
			h.version(w, r, rp, name, version, latest)
		default:
			h.download(w, r, rp, name, version, latest)
		}
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// errorCodes are the Supermarket's error codes, by status.
var errorCodes = map[int]string{
	http.StatusBadRequest: "INVALID_DATA", http.StatusUnauthorized: "UNAUTHORIZED", http.StatusForbidden: "FORBIDDEN",
	http.StatusNotFound: "NOT_FOUND", http.StatusMethodNotAllowed: "METHOD_NOT_ALLOWED", http.StatusConflict: "CONFLICT",
	http.StatusRequestEntityTooLarge: "INVALID_DATA",
}

// fail answers with the status httpx gives err, in the Supermarket's error form, whose first message knife shows.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	msg := httpx.Message(w, h.svc.Log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	code := errorCodes[status]
	if code == "" {
		code = "INTERNAL_ERROR"
	}
	writeJSON(w, status, map[string]any{"error_code": code, "error_messages": []string{msg}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// members returns the chef members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out
}

// allMembers returns the chef members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where a share goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	switch rp.Kind {
	case repo.Local:
		return rp, nil
	case repo.Virtual:
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		t, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if t.Format != Name || t.Kind != repo.Local {
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local chef repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept shares", httpx.ErrMethod)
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
