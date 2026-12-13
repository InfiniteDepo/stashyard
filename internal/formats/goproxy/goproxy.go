// SPDX-License-Identifier: Apache-2.0

// Package goproxy is the Go modules format: a GOPROXY server with local, remote (a caching proxy of
// proxy.golang.org or any module proxy) and virtual repositories, and a proxy of the checksum database:
//
//	GET    /go/<repo>/<module>/@v/list                 versions (tagged; pseudo-versions are left out)
//	GET    /go/<repo>/<module>/@v/<version>.info       {"Version", "Time"}
//	GET    /go/<repo>/<module>/@v/<version>.mod        go.mod
//	GET    /go/<repo>/<module>/@v/<version>.zip        module zip
//	GET    /go/<repo>/<module>/@latest                 the latest version's .info
//	PUT    /go/<repo>/<module>/@v/<version>.zip        upload a module zip (local; .mod and .info are derived)
//	DELETE /go/<repo>/<module>/@v/<version>.zip        delete a version (local)
//	GET    /go/<repo>/sumdb/<db>/...                   checksum database proxy (through remote members)
//
// Module paths and versions are case-encoded as the GOPROXY protocol does (github.com/!azure is
// github.com/Azure), and stored that way:
//
//	<module>/@v/<version>.zip, .mod, .info     a version
//	<module>/@v/list, <module>/@latest         a remote's cached version list and latest version
//	_sumdb/<db>/...                            a remote's cached checksum database tiles and lookups, and its tree head
package goproxy

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"
	"golang.org/x/mod/module"
	"golang.org/x/mod/semver"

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
const Name = "go"

// dirSumdb holds a remote's cached checksum database responses. No module path starts with it: a module path's
// first element is a domain name, with a dot.
const dirSumdb = "_sumdb"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show modules, not cached checksum database responses.
func (Format) HiddenFolders() []string { return []string{dirSumdb} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Cached version lists and checksum database responses are not versions: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// A remote proxies checksum databases, verified with their keys (sumdb.go).
	repo.RegisterFeatures(Name, repo.FeatureSumdbKeys)
}

type handler struct {
	svc *format.Services
}

// mod is a module path, decoded and as the protocol encodes it (the stored folder name).
type mod struct {
	path, esc string
}

// folder is the module's folder, which permissions match.
func (m mod) folder() string { return m.esc + "/" }

// file is the stored path of a version's file (ext is .info, .mod or .zip).
func (m mod) file(version, ext string) string {
	ev, _ := module.EscapeVersion(version)
	return m.esc + "/@v/" + ev + ext
}

// purl is the package URL of a version. The golang type puts the path's last element in the name.
func (m mod) purl(version string) string {
	ns, name := "", m.path
	if i := strings.LastIndexByte(m.path, '/'); i >= 0 {
		ns, name = m.path[:i], m.path[i+1:]
	}
	return packageurl.NewPackageURL("golang", ns, name, version, nil, "").ToString()
}

// canonical reports whether v is a canonical module version (v1.2.3, v1.2.3-pre, v2.0.0+incompatible, or a
// pseudo-version), as module files are named.
func canonical(v string) bool {
	base := strings.TrimSuffix(v, "+incompatible")
	return semver.IsValid(base) && semver.Canonical(base) == base
}

// errNoRoute is a request path that names no module file.
var errNoRoute = errors.New("no such route")

// request is a module request below a repository: <module>/@v/list, <module>/@latest, or a version's file
// <module>/@v/<version>.<ext>, whose version and ext ("info", "mod" or "zip") are set.
type request struct {
	m                  mod
	file, version, ext string
}

// parseRequest reads a module request path (below /go/<repo>/, sumdb/ excluded). Paths that name no module file
// are errNoRoute; an invalid module path or version is an error saying so.
func parseRequest(rest string) (request, error) {
	var escMod, file string
	if i := strings.Index(rest, "/@v/"); i > 0 {
		escMod, file = rest[:i], rest[i+len("/@v/"):]
	} else if m, ok := strings.CutSuffix(rest, "/@latest"); ok && m != "" {
		escMod, file = m, "@latest"
	} else {
		return request{}, errNoRoute
	}
	path, err := module.UnescapePath(escMod)
	if err == nil {
		err = module.CheckPath(path)
	}
	if err != nil {
		return request{}, errors.New("invalid module path")
	}
	req := request{m: mod{path: path, esc: escMod}, file: file}
	if file == "list" || file == "@latest" {
		return req, nil
	}
	i := strings.LastIndexByte(file, '.')
	req.ext = file[i+1:]
	if i <= 0 || !slices.Contains([]string{"info", "mod", "zip"}, req.ext) {
		return request{}, errNoRoute
	}
	if req.version, err = module.UnescapeVersion(file[:i]); err != nil {
		return request{}, errors.New("invalid version")
	}
	return req, nil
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
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	if db, p, ok := strings.Cut(strings.TrimPrefix(rest, "sumdb/"), "/"); strings.HasPrefix(rest, "sumdb/") && ok && get {
		h.sumdb(w, r, rp, db, p)
		return
	}
	req, err := parseRequest(rest)
	switch {
	case errors.Is(err, errNoRoute):
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		return
	case err != nil:
		h.fail(w, fmt.Errorf("%w: %w", httpx.ErrNotFound, err))
		return
	}
	m, file, version, ext := req.m, req.file, req.version, req.ext
	if file == "list" || file == "@latest" {
		if !get {
			h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrMethod, r.Method, r.URL.Path))
			return
		}
		if file == "list" {
			h.list(w, r, rp, m)
		} else {
			h.latest(w, r, rp, m)
		}
		return
	}
	switch {
	case get:
		h.serve(w, r, rp, m, version, "."+ext)
	case r.Method == http.MethodPut && ext == "zip":
		h.upload(w, r, rp, m, version)
	case r.Method == http.MethodDelete && ext == "zip":
		h.delete(w, r, rp, m, version)
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrMethod, r.Method, r.URL.Path))
	}
}

// authorize checks the caller's permission on a module's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, m mod, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, m.folder(), action)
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

// members returns the Go members of a virtual repository the caller may read the module in (any module, if m is
// nil: the caller may read the member's root).
func (h *handler) members(r *http.Request, rp *repo.Repository, m *mod, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, mr := range h.allMembers(r.Context(), rp) {
		if m != nil && h.authorize(r, mr, *m, auth.Read) != nil {
			continue
		}
		if m == nil && h.svc.Auth.Authorize(r, mr, "", auth.Read) != nil {
			continue
		}
		out = append(out, mr)
	}
	return out, nil
}

// allMembers returns the Go members of a virtual repository, without regard to the caller's permissions.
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
// version of the module. It looks at every member, whatever the caller may read: remote versions of a module
// hosted locally must stay hidden from callers who cannot see the local ones too (dependency confusion).
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, m mod, depth int) (bool, error) {
	for _, mr := range members {
		switch mr.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, mr.ID, m.esc+"/@v/", 1, "", 1)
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
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, mr), m, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// protectMetadata keeps cached version lists and checksum database responses whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirSumdb+"/") || strings.HasSuffix(it.Path, "/@v/list") || strings.HasSuffix(it.Path, "/@latest") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
