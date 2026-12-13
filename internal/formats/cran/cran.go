// SPDX-License-Identifier: Apache-2.0

// Package cran serves R package repositories laid out as CRAN is, which install.packages and its kin read:
//
//	GET    /cran/<repo>/src/contrib/PACKAGES[.gz]                         the source package index
//	GET    /cran/<repo>/src/contrib/<pkg>_<version>.tar.gz                a source package (any version)
//	GET    /cran/<repo>/src/contrib/Archive/<pkg>/<pkg>_<version>.tar.gz  the same, where CRAN keeps older versions
//	GET    /cran/<repo>/bin/windows/contrib/<r>/PACKAGES[.gz]             Windows binaries for R <r> (x.y), as .zip
//	GET    /cran/<repo>/bin/macosx[/<flavor>]/contrib/<r>/PACKAGES[.gz]   macOS binaries, as .tgz
//	PUT    /cran/<repo>/<directory>/<pkg>_<version>.<ext>                 upload a package (local, or a virtual's target)
//	DELETE /cran/<repo>/<directory>/<pkg>_<version>.<ext>                 delete one
//
// The indexes are built from the packages' DESCRIPTION files and list each package's highest version. PACKAGES.rds
// is not served; R then reads PACKAGES.gz.
package cran

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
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
const Name = "cran"

// dirMeta holds a remote's cached indexes.
const dirMeta = "_cran"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// srcDir is the source packages' directory.
const srcDir = "src/contrib"

var (
	// nameRE is an R package name: letters, digits and dots, starting with a letter, not ending with a dot, at least
	// two characters.
	nameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9.]*[A-Za-z0-9]$`)
	// versionRE is an R package version: at least two numbers, separated by "." or "-".
	versionRE = regexp.MustCompile(`^[0-9]+([.-][0-9]+)+$`)
	// windowsRE and macRE are the binary directories.
	windowsRE = regexp.MustCompile(`^bin/windows/contrib/[0-9]+\.[0-9]+$`)
	macRE     = regexp.MustCompile(`^bin/macosx/(?:[a-z0-9][a-z0-9._-]{0,63}/)?contrib/[0-9]+\.[0-9]+$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show packages, not cached indexes.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, parsed: newMemo()}
}

func init() {
	// A remote's cached indexes are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a package's versions per folder: a CRAN repository's directories hold source packages and
	// binaries for each R version, and a package's newest binary for one R version says nothing of another.
	cleanup.RegisterScope("cran", cleanup.FolderScope)
}

type handler struct {
	svc    *format.Services
	parsed *memo
}

// extOf returns the package file extension of a repository directory, or "" if dir is not one.
func extOf(dir string) string {
	switch {
	case dir == srcDir:
		return ".tar.gz"
	case windowsRE.MatchString(dir):
		return ".zip"
	case macRE.MatchString(dir) && !strings.HasPrefix(dir, "bin/macosx/contrib/contrib/"):
		return ".tgz"
	}
	return ""
}

// pkgFile is a package file in a repository directory.
type pkgFile struct {
	dir, name, version string
}

func (f pkgFile) ext() string  { return extOf(f.dir) }
func (f pkgFile) file() string { return f.name + "_" + f.version + f.ext() }
func (f pkgFile) path() string { return f.dir + "/" + f.file() }

// parseFile reads a package file's name and version from its file name in dir.
func parseFile(dir, file string) (pkgFile, bool) {
	ext := extOf(dir)
	base, ok := strings.CutSuffix(file, ext)
	if ext == "" || !ok {
		return pkgFile{}, false
	}
	name, version, ok := strings.Cut(base, "_")
	if !ok || !nameRE.MatchString(name) || !versionRE.MatchString(version) {
		return pkgFile{}, false
	}
	return pkgFile{dir: dir, name: name, version: version}, true
}

func purlOf(name, version string) string { return "pkg:cran/" + name + "@" + version }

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
	dir, file := path.Dir(rest), path.Base(rest)
	if rest != path.Clean(rest) || strings.HasPrefix(rest, "/") {
		dir = ""
	}
	notFound := fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path)
	switch {
	case extOf(dir) != "" && (file == "PACKAGES" || file == "PACKAGES.gz"):
		if !get {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.index(w, r, rp, dir, file == "PACKAGES.gz")
	case extOf(dir) != "":
		f, ok := parseFile(dir, file)
		if !ok {
			h.fail(w, notFound)
			return
		}
		switch {
		case get:
			h.download(w, r, rp, f)
		case r.Method == http.MethodPut:
			h.upload(w, r, rp, f)
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, f)
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
	case strings.HasPrefix(dir, srcDir+"/Archive/") && get:
		// Archive/<pkg>/<pkg>_<version>.tar.gz: the same package file as under src/contrib.
		f, ok := parseFile(srcDir, file)
		if !ok || dir != srcDir+"/Archive/"+f.name {
			h.fail(w, notFound)
			return
		}
		h.download(w, r, rp, f)
	default:
		h.fail(w, notFound)
	}
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// fail answers with the status httpx gives err, as plain text, which R prints. A 401 asks for basic credentials.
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
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_, _ = fmt.Fprintln(w, msg) // #nosec G705 -- text/plain, served with nosniff
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// allMembers returns the cran members of a virtual repository, without regard to the caller's permissions.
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

// protectMetadata keeps a remote's cached indexes whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
