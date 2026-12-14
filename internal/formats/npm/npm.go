// SPDX-License-Identifier: Apache-2.0

// Package npm is the npm registry format, with local, remote (a caching proxy of registry.npmjs.org or any npm
// registry) and virtual repositories. Clients use https://<host>/npm/<repo>/ as their registry:
//
//	GET    /npm/<repo>/<name>                       packument (all versions, dist-tags)
//	GET    /npm/<repo>/<name>/<version|tag>         one version
//	GET    /npm/<repo>/<name>/-/<file>.tgz          tarball
//	PUT    /npm/<repo>/<name>                       publish, deprecate, unpublish versions
//	DELETE /npm/<repo>/<name>/-rev/<rev>            unpublish the package
//	DELETE /npm/<repo>/<name>/-/<file>/-rev/<rev>   delete a tarball
//	GET    /npm/<repo>/-/package/<name>/dist-tags   dist-tags; PUT and DELETE .../dist-tags/<tag>
//	POST   /npm/<repo>/-/npm/v1/security/advisories/bulk   npm audit, answered from the vulnerability database
//	GET    /npm/<repo>/-/whoami, /-/ping
//
// Names may be scoped (@scope/name, also written @scope%2fname). In the repository a package is a folder:
//
//	<name>/-/<name without scope>-<version>.tgz   tarballs, with the version's package.json in the metadata
//	<name>/_npm/dist-tags.json                    dist-tags of a local package
//	<name>/_npm/packument.json                    a remote package's upstream packument, refreshed after metadataTTL
package npm

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Name is the format identifier.
const Name = "npm"

// dirMeta holds a package's registry metadata, next to its tarballs in "-".
const dirMeta = "_npm"

const (
	fileDistTags  = "dist-tags.json"
	filePackument = "packument.json"
)

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// nameRE accepts npm package names, including legacy ones with capitals.
var nameRE = regexp.MustCompile(`^(?:@[a-zA-Z0-9][a-zA-Z0-9._~-]*/)?[a-zA-Z0-9][a-zA-Z0-9._~-]*$`)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show tarballs, not registry metadata.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, docs: newDocCache(docCacheBytes)}
}

func init() {
	// Registry metadata is not a version: cleanup rules never delete it.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
	// docs holds parsed upstream packuments of remote repositories.
	docs *docCache
}

// validName reports whether name is a package name the registry serves.
func validName(name string) bool { return len(name) <= 214 && nameRE.MatchString(name) }

// baseName is the name without its scope.
func baseName(name string) string {
	if i := strings.LastIndexByte(name, '/'); i >= 0 {
		return name[i+1:]
	}
	return name
}

// tarballPath is where a version's tarball is stored.
func tarballPath(name, version string) string {
	return name + "/-/" + baseName(name) + "-" + version + ".tgz"
}

// purlOf is the package URL of a version.
func purlOf(name, version string) string {
	ns, n := "", name
	if i := strings.IndexByte(name, '/'); i >= 0 {
		ns, n = name[:i], name[i+1:]
	}
	return packageurl.NewPackageURL("npm", ns, n, version, nil, "").ToString()
}

// escapedName is how a name appears in URLs: a scoped name's slash is %2f.
func escapedName(name string) string {
	return strings.Replace(url.PathEscape(name), "%2F", "%2f", 1)
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	repoName, rest, _ := strings.Cut(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	rest, err := url.PathUnescape(rest)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: bad path escape", httpx.ErrBadRequest))
		return
	}
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, repoName)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	segs := strings.Split(rest, "/")
	if segs[0] == "-" {
		h.special(w, r, rp, segs[1:])
		return
	}
	name, tail, ok := splitName(segs)
	if !ok {
		h.fail(w, fmt.Errorf("%w: invalid package name", httpx.ErrNotFound))
		return
	}
	switch {
	case len(tail) == 0 && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.getPackument(w, r, rp, name)
	case len(tail) == 0 && r.Method == http.MethodPut:
		h.put(w, r, rp, name, "")
	case len(tail) == 2 && tail[0] == "-rev" && r.Method == http.MethodPut:
		h.put(w, r, rp, name, tail[1])
	case len(tail) == 2 && tail[0] == "-rev" && r.Method == http.MethodDelete:
		h.unpublishAll(w, r, rp, name)
	case len(tail) == 1 && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.getVersion(w, r, rp, name, tail[0])
	case len(tail) >= 2 && tail[0] == "-" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.getTarball(w, r, rp, name, tail[len(tail)-1])
	case len(tail) >= 4 && tail[0] == "-" && tail[len(tail)-2] == "-rev" && r.Method == http.MethodDelete:
		h.deleteTarball(w, r, rp, name, tail[len(tail)-3])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// splitName takes a package name (one segment, or two for a scope) off the front of a path.
func splitName(segs []string) (string, []string, bool) {
	name, tail := segs[0], segs[1:]
	if strings.HasPrefix(name, "@") {
		if len(segs) < 2 {
			return "", nil, false
		}
		name, tail = segs[0]+"/"+segs[1], segs[2:]
	}
	return name, tail, validName(name)
}

// special serves the /-/ endpoints.
func (h *handler) special(w http.ResponseWriter, r *http.Request, rp *repo.Repository, segs []string) {
	p := strings.Join(segs, "/")
	switch {
	case p == "ping" && r.Method == http.MethodGet:
		httpx.JSON(w, http.StatusOK, map[string]any{})
	case p == "whoami" && r.Method == http.MethodGet:
		if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
			h.fail(w, err)
			return
		}
		actor := h.svc.Auth.Actor(r)
		if actor == "anonymous" {
			h.fail(w, fmt.Errorf("%w: log in first", auth.ErrUnauthenticated))
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"username": actor})
	case p == "npm/v1/security/advisories/bulk" && r.Method == http.MethodPost:
		h.auditBulk(w, r, rp)
	case len(segs) >= 3 && segs[0] == "package":
		name, tail, ok := splitName(segs[1:])
		if !ok || len(tail) == 0 || tail[0] != "dist-tags" {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
			return
		}
		h.distTags(w, r, rp, name, tail[1:])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// authorize checks the caller's permission on a package's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, name string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, name+"/-", action)
}

// fail writes an error as npm clients expect: {"error": "..."}, which they print.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	httpx.Error(w, h.svc.Log, err)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) || httpx.Status(err) == http.StatusNotFound
}

func writeJSON(w http.ResponseWriter, r *http.Request, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		http.Error(w, httpx.Message(w, slog.Default(), http.StatusInternalServerError, err), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	if r.Method == http.MethodHead {
		return
	}
	_, _ = w.Write(b)
}
