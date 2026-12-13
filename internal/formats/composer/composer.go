// SPDX-License-Identifier: Apache-2.0

// Package composer serves Composer repositories (the Composer 2 metadata protocol):
//
//	GET    /composer/<repo>/packages.json                     the repository's root (metadata-url, advisories API)
//	GET    /composer/<repo>/p2/<vendor>/<name>.json           a package's tagged versions (and <name>~dev.json)
//	GET    /composer/<repo>/dists/<vendor>/<name>/<key>.zip   a version's archive
//	PUT    /composer/<repo>/<file>.zip[?version=<v>]          upload an archive with a composer.json
//	DELETE /composer/<repo>/dists/<vendor>/<name>/<key>.zip   delete a version (local)
//	POST   /composer/<repo>/api/security-advisories/          composer audit (packages[]=<vendor>/<name>; GET too)
//	PUT    /composer/<repo>/github-token                      a remote's GitHub token (DELETE removes it)
package composer

import (
	"context"
	"errors"
	"fmt"
	"net/http"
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
const Name = "composer"

// dirMeta holds a remote's cached metadata and its GitHub token.
const dirMeta = "_composer"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show archives, not cached metadata.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// SealedFiles implements format.Sealer: a remote's GitHub token is stored sealed.
func (Format) SealedFiles() []format.SealedFile {
	return []format.SealedFile{{Path: tokenPath, Lock: tokenLock}}
}

// tokenLock names the lock under which a remote's GitHub token is stored, removed (and re-wrapped).
func tokenLock(repository string) []string { return []string{Name, "github-token", repository} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached metadata and token are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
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
	segs := strings.Split(rest, "/")
	switch {
	case rest == "packages.json" && get:
		h.root(w, r, rp)
	case len(segs) == 3 && segs[0] == "p2" && strings.HasSuffix(segs[2], ".json") && get:
		name, dev := strings.TrimSuffix(segs[2], ".json"), false
		if n, ok := strings.CutSuffix(name, "~dev"); ok {
			name, dev = n, true
		}
		h.metadata(w, r, rp, segs[1]+"/"+name, dev)
	case len(segs) == 4 && segs[0] == "dists" && strings.HasSuffix(segs[3], ".zip") && get:
		h.download(w, r, rp, segs[1]+"/"+segs[2], strings.TrimSuffix(segs[3], ".zip"))
	case len(segs) == 4 && segs[0] == "dists" && strings.HasSuffix(segs[3], ".zip") && r.Method == http.MethodDelete:
		h.delete(w, r, rp, segs[1]+"/"+segs[2], strings.TrimSuffix(segs[3], ".zip"))
	case len(segs) == 1 && strings.HasSuffix(rest, ".zip") && r.Method == http.MethodPut:
		h.upload(w, r, rp)
	case (rest == "api/security-advisories/" || rest == "api/security-advisories") && (get || r.Method == http.MethodPost):
		h.advisories(w, r, rp)
	case rest == "github-token" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		h.githubToken(w, r, rp)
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

// members returns the composer members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out, nil
}

// allMembers returns the composer members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps a remote's cached metadata and token whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
