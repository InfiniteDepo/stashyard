// SPDX-License-Identifier: Apache-2.0

// Package bazel serves Bazel modules as a Bzlmod registry, the layout the Bazel Central Registry has, with a
// registry URL of /bazel/<repo> (bazel --registry=<URL>):
//
//	GET    /bazel/<repo>/bazel_registry.json                         the registry's settings: no mirrors
//	GET    /bazel/<repo>/modules/<name>/metadata.json                a module's versions and yanked versions
//	GET    /bazel/<repo>/modules/<name>/<version>/MODULE.bazel       a version's module file
//	GET    /bazel/<repo>/modules/<name>/<version>/source.json        where its source archive is, and its integrity
//	GET    /bazel/<repo>/modules/<name>/<version>/patches/<file>     a patch source.json names (remote)
//	GET    /bazel/<repo>/modules/<name>/<version>/overlay/<path>     an overlay file source.json names (remote)
//	GET    /bazel/<repo>/files/<name>/<version>/<file>               a source archive
//	POST   /bazel/<repo>/api/modules                                 publish a source archive (the file, or multipart
//	                                                                 "file"): its MODULE.bazel names the module
//	DELETE /bazel/<repo>/modules/<name>/<version>                    delete a version (local)
//
// The source.json a repository serves points its archive at the repository itself, so Bazel downloads it through
// the server: an archive a local repository hosts, or one a remote caches from where its upstream's source.json says
// (on the upstream's host, or one remote.fileHosts lists; other archives are left where the upstream has them).
//
// Storage layout:
//
//	<name>/<version>/<name>-<version>.tar.gz   a published module's source archive
//	<name>/<version>/<file>                    a remote's cached source archive, named as upstream
//	_bazel/remote/<name>/...                   a remote's cached registry files
package bazel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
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
const Name = "bazel"

// dirMeta holds a remote's cached registry files.
const dirMeta = "_bazel"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// nameRE is a module name as Bazel accepts it: lowercase letters, digits, dots, hyphens and underscores,
	// starting with a letter and ending with a letter or digit.
	nameRE = regexp.MustCompile(`^[a-z]([a-z0-9._-]{0,62}[a-z0-9])?$`)
	// versionRE is a version as Bazel reads it: dot-separated release identifiers, then an optional pre-release
	// (after "-") and build metadata (after "+"). The empty version, which Bazel allows for overridden modules,
	// is not a registry version.
	versionRE = regexp.MustCompile(`^[0-9A-Za-z]+(\.[0-9A-Za-z]+)*(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$`)
	// fileRE is a file name: a source archive or a patch.
	fileRE = regexp.MustCompile(`^[A-Za-z0-9_+@=-][A-Za-z0-9._+@=-]{0,199}$`)
	// overlaySegRE is a segment of an overlay file's path, which may be a dot file such as .bazelrc.
	overlaySegRE = regexp.MustCompile(`^[A-Za-z0-9._+@=-]{1,200}$`)
)

func validName(s string) bool    { return nameRE.MatchString(s) && !strings.Contains(s, "..") }
func validVersion(s string) bool { return len(s) <= 128 && versionRE.MatchString(s) }

// validFile reports whether s is a file name the server stores: no path, no "." or "..".
func validFile(s string) bool { return fileRE.MatchString(s) && s != "." && s != ".." }

// validOverlay reports whether s is a relative path of file names, as an overlay's keys are: dot files are allowed,
// "." and ".." are not.
func validOverlay(s string) bool {
	segs := strings.Split(s, "/")
	if len(segs) > 32 || len(s) > 1024 {
		return false
	}
	for _, seg := range segs {
		if !overlaySegRE.MatchString(seg) || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show source archives, not a remote's cached registry files.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached registry files are not modules: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Each version is in a folder of its own; cleanup keeps a module's newest versions, whatever their folders.
	cleanup.RegisterScope(Name, cleanup.Unscoped)
}

type handler struct {
	svc *format.Services
}

// versionDir is the folder of a module version's files; permissions on it decide who reads the version.
func versionDir(name, version string) string { return name + "/" + version + "/" }

// archiveName is the name of a published module's source archive.
func archiveName(name, version string) string { return name + "-" + version + ".tar.gz" }

// archivePath is where a published module's source archive is stored.
func archivePath(name, version string) string {
	return versionDir(name, version) + archiveName(name, version)
}

func purl(name, version string) string { return "pkg:bazel/" + name + "@" + version }

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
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
	switch {
	case rest == "bazel_registry.json":
		if !get {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.registry(w, r, rp)
	case len(segs) == 2 && segs[0] == "api" && segs[1] == "modules":
		if r.Method != http.MethodPost && r.Method != http.MethodPut {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.upload(w, r, rp)
	case len(segs) >= 3 && segs[0] == "modules":
		h.moduleRoute(w, r, rp, segs[1:], get)
	case len(segs) == 4 && segs[0] == "files":
		switch {
		case !validName(segs[1]) || !validVersion(segs[2]) || !validFile(segs[3]):
			h.fail(w, fmt.Errorf("%w: file %s", httpx.ErrNotFound, rest))
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.download(w, r, rp, segs[1], segs[2], segs[3])
		}
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// moduleRoute serves modules/<name>/...: segs is <name> and what follows.
func (h *handler) moduleRoute(w http.ResponseWriter, r *http.Request, rp *repo.Repository, segs []string, get bool) {
	name := segs[0]
	if !validName(name) {
		h.fail(w, fmt.Errorf("%w: module %s", httpx.ErrNotFound, name))
		return
	}
	if len(segs) == 2 && segs[1] == "metadata.json" {
		if !get {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.metadata(w, r, rp, name)
		return
	}
	version := segs[1]
	if !validVersion(version) {
		h.fail(w, fmt.Errorf("%w: version %s", httpx.ErrNotFound, version))
		return
	}
	if len(segs) == 2 {
		if r.Method != http.MethodDelete {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.delete(w, r, rp, name, version)
		return
	}
	if !get {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		return
	}
	switch {
	case len(segs) == 3 && segs[2] == "MODULE.bazel":
		h.moduleFile(w, r, rp, name, version)
	case len(segs) == 3 && segs[2] == "source.json":
		h.source(w, r, rp, name, version)
	case len(segs) == 4 && segs[2] == "patches" && validFile(segs[3]):
		h.extra(w, r, rp, name, version, "patches", segs[3])
	case len(segs) >= 4 && segs[2] == "overlay" && validOverlay(strings.Join(segs[3:], "/")):
		h.extra(w, r, rp, name, version, "overlay", strings.Join(segs[3:], "/"))
	default:
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
	}
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// fail answers with the status httpx gives err, as a JSON error.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	msg := httpx.Message(w, h.svc.Log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	writeJSON(w, status, map[string]string{"error": msg})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

// writeFile answers with a registry file. Bazel records registry files' hashes in its lockfile: the bytes are the
// same on every request.
func writeFile(w http.ResponseWriter, r *http.Request, contentType string, b []byte) {
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Length", fmt.Sprint(len(b)))
	w.WriteHeader(http.StatusOK)
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- registry files, served as application/json or text/plain with nosniff
	}
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// filesURL is where rp serves a module version's files.
func (h *handler) filesURL(r *http.Request, rp *repo.Repository, name, version string) string {
	return h.svc.BaseURL(r) + "/bazel/" + url.PathEscape(rp.Name) + "/files/" + name + "/" + version + "/"
}

// members returns the bazel members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out
}

// allMembers returns the bazel members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where a publish goes: the repository itself if local, or a virtual repository's default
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local bazel repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept publishes", httpx.ErrMethod)
}

// protectMetadata keeps a remote's cached registry files whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
