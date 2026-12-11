// SPDX-License-Identifier: Apache-2.0

// Package conda is the conda channel format (conda, mamba, micromamba, pixi), with local, remote (a caching proxy
// of a channel such as conda-forge) and virtual repositories. A repository is a channel:
//
//	GET    /conda/<repo>/<subdir>/repodata.json             the subdir's package index (and .zst; current_repodata.json)
//	GET    /conda/<repo>/<subdir>/<name>-<ver>-<build>.<ext> a package (.tar.bz2 or .conda)
//	GET    /conda/<repo>/channeldata.json                   a remote's channel data (passed through)
//	PUT    /conda/<repo>/[<subdir>/]<file>                  upload a package (local, virtual)
//	DELETE /conda/<repo>/<subdir>/<file>                    delete a package (local, virtual)
//
// Local and virtual repositories generate repodata.json from the stored packages (and, for a virtual repository,
// its remote members' repodata.json); remote repositories pass the upstream's through and check packages against
// it.
//
// The repository stores:
//
//	<subdir>/<name>-<version>-<build>.<ext>   a package, with its repodata record
//	<subdir>/repodata.json[.zst|.bz2], ...    a remote's cached upstream index files
package conda

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"

	"golang.org/x/sync/singleflight"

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
const Name = "conda"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// indexFiles are the index files of a subdir clients read; the generated ones are repodata.json (also served as
// current_repodata.json) and its zstd form.
var indexFiles = map[string]bool{"repodata.json": true, "repodata.json.zst": true, "current_repodata.json": true,
	"repodata.json.bz2": true, "current_repodata.json.zst": true}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, gens: map[string]*genIndex{}, pkgIdx: map[string]*pkgIndex{}}
}

func init() {
	// A remote's cached index files are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services

	mu       sync.Mutex
	gens     map[string]*genIndex // generated repodata, by inputs (and caller, if filtered)
	pkgIdx   map[string]*pkgIndex // remotes' package checksums, by repository and subdir
	seq      int
	building singleflight.Group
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
	case rest == "channeldata.json" && get:
		h.channeldata(w, r, rp)
	case len(segs) == 2 && indexFiles[segs[1]] && get:
		h.index(w, r, rp, segs[0], segs[1])
	case len(segs) == 2 && extOf(segs[1]) != "" && get:
		h.download(w, r, rp, segs[0], segs[1])
	case len(segs) <= 2 && extOf(segs[len(segs)-1]) != "" && r.Method == http.MethodPut:
		subdir := ""
		if len(segs) == 2 {
			subdir = segs[0]
		}
		h.upload(w, r, rp, subdir)
	case len(segs) == 2 && extOf(segs[1]) != "" && r.Method == http.MethodDelete:
		h.delete(w, r, rp, segs[0], segs[1])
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

// members returns the conda members of a virtual repository the caller may read somewhere in.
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

// allMembers returns the conda members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps a remote's cached index files whatever the cleanup rules say: they are not packages (and
// packages are checked against them).
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if extOf(it.Path) == "" {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
