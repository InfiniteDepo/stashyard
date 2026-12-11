// SPDX-License-Identifier: Apache-2.0

// Package pypi is the Python package index format, with local, remote (a caching proxy of pypi.org or any index
// with the simple API) and virtual repositories, for pip, uv, Poetry, twine and other clients:
//
//	GET  /pypi/<repo>/simple/                       project list (PEP 503 HTML or PEP 691 JSON, by Accept)
//	GET  /pypi/<repo>/simple/<project>/             a project's files, with sha256 hashes, requires-python, yanked
//	GET  /pypi/<repo>/packages/<project>/<file>     download (remote: fetched once, verified, then cached)
//	GET  /pypi/<repo>/pypi/<project>/json           JSON API (also /pypi/<project>/<version>/json)
//	POST /pypi/<repo>/                              upload (twine; the legacy upload API, also at /legacy/)
//	DELETE /pypi/<repo>/packages/<project>/<file>   delete a file (local)
//
// In the repository, a project is a folder named by its normalized name (PEP 503):
//
//	<project>/<file>               a distribution (wheel, sdist), with its version and requires-python as metadata
//	<project>/_pypi/simple.json    a remote's cached project page, refreshed after metadataTTL
package pypi

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"

	pep440 "github.com/aquasecurity/go-pep440-version"
	"github.com/package-url/packageurl-go"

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
const Name = "pypi"

// dirMeta holds a remote project's cached index page, next to its files.
const dirMeta = "_pypi"

const fileSimple = "simple.json"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	separatorsRE = regexp.MustCompile(`[-_.]+`)
	// projectRE accepts project names (PEP 508), before normalization.
	projectRE = regexp.MustCompile(`^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?$`)
	// fileRE accepts distribution file names: no path separators, no leading dot.
	fileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+!-]*$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show distributions, not cached index pages.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Cached index pages are not versions: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
}

// normalize is a project's normalized name (PEP 503).
func normalize(name string) string { return strings.ToLower(separatorsRE.ReplaceAllString(name, "-")) }

func validProject(name string) bool { return len(name) <= 200 && projectRE.MatchString(name) }

func validFile(name string) bool { return len(name) <= 255 && fileRE.MatchString(name) }

// purlOf is the package URL of a project version.
func purlOf(project, version string) string {
	return packageurl.NewPackageURL("pypi", "", project, version, nil, "").ToString()
}

// distExtensions are the distribution file types, longest first.
var distExtensions = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tar.zst", ".whl", ".zip", ".egg", ".tgz", ".tar"}

// packageType names a distribution file's type as the JSON API does.
func packageType(file string) string {
	switch {
	case strings.HasSuffix(file, ".whl"):
		return "bdist_wheel"
	case strings.HasSuffix(file, ".egg"):
		return "bdist_egg"
	default:
		return "sdist"
	}
}

// versionOf reads the version from a distribution file name of the project: wheels and eggs
// (<name>-<version>-<tags>.whl), sdists (<name>-<version>.tar.gz). ok is false if the name is not the project's.
func versionOf(project, file string) (string, bool) {
	base := ""
	for _, ext := range distExtensions {
		if strings.HasSuffix(file, ext) {
			base = strings.TrimSuffix(file, ext)
			break
		}
	}
	if base == "" {
		return "", false
	}
	binary := strings.HasSuffix(file, ".whl") || strings.HasSuffix(file, ".egg")
	for i := 1; i < len(base); i++ {
		if base[i] != '-' || normalize(base[:i]) != project {
			continue
		}
		rest := base[i+1:]
		if binary {
			rest, _, _ = strings.Cut(rest, "-")
		}
		if rest != "" {
			return rest, true
		}
	}
	return "", false
}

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
	segs := strings.Split(strings.TrimSuffix(rest, "/"), "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case (rest == "" || rest == "legacy/" || rest == "legacy") && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case segs[0] == "simple" && len(segs) == 1 && get:
		h.index(w, r, rp)
	case segs[0] == "simple" && len(segs) == 2 && get:
		h.project(w, r, rp, segs[1])
	case segs[0] == "packages" && len(segs) == 3 && get:
		h.download(w, r, rp, segs[1], segs[2])
	case segs[0] == "packages" && len(segs) == 3 && r.Method == http.MethodDelete:
		h.delete(w, r, rp, segs[1], segs[2])
	case segs[0] == "pypi" && len(segs) == 3 && segs[2] == "json" && get:
		h.jsonAPI(w, r, rp, segs[1], "")
	case segs[0] == "pypi" && len(segs) == 4 && segs[3] == "json" && get:
		h.jsonAPI(w, r, rp, segs[1], segs[2])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// readsEverything reports whether the caller may read every path of rp, so listings need no per-project checks.
func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// canonicalVersion is a version in its PEP 440 normal form (1.0.0-RC1 is 1.0.0rc1), so package URLs match
// advisories. ok is false if it is not a PEP 440 version.
func canonicalVersion(v string) (string, bool) {
	pv, err := pep440.Parse(v)
	if err != nil {
		return v, false
	}
	return pv.String(), true
}

// authorize checks the caller's permission on a project's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, project string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, project+"/", action)
}

func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	httpx.Error(w, h.svc.Log, err)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// members returns the PyPI members of a virtual repository the caller may read the project in.
func (h *handler) members(r *http.Request, rp *repo.Repository, project string, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if project != "" && h.authorize(r, m, project, auth.Read) != nil {
			continue
		}
		if project == "" && h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// allMembers returns the PyPI members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// hostedLocally reports whether a local repository among the members (or nested in a virtual member) holds a
// file of the project. It looks at every member, whatever the caller may read: it reveals nothing, and remote
// files must stay hidden from callers who cannot see the local ones too.
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, project string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, m.ID, project+"/", 1, "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth >= maxVirtualDepth {
				continue
			}
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, m), project, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// protectMetadata keeps cached index pages whatever the cleanup rules say: they are not versions.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if path.Base(path.Dir(it.Path)) == dirMeta {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
