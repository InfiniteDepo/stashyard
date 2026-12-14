// SPDX-License-Identifier: Apache-2.0

// Package apk is the Alpine Linux apk repository format, with local, remote (a caching proxy of an Alpine mirror
// or any apk repository) and virtual repositories. A repository line names a branch and component below the
// repository, as Alpine mirrors do (https://registry.example.org/apk/alpine/v3.20/main):
//
//	GET    /apk/<repo>/keys/stashyard-<repo>.rsa.pub                      the signing key (local, virtual)
//	GET    /apk/<repo>/<branch>/<comp>/<arch>/APKINDEX.tar.gz             the signed index
//	GET    /apk/<repo>/<branch>/<comp>/<arch>/<name>-<version>.apk        a package
//	PUT    /apk/<repo>/<branch>/<comp>/<file>.apk                         upload a package (local, virtual)
//	DELETE /apk/<repo>/<branch>/<comp>/<arch>/<name>-<version>.apk        delete a package (local, virtual)
//	PUT    /apk/<repo>/trusted/<key name>, DELETE                         the upstream's keys (remote; manage)
//
// Local and virtual repositories generate their indexes and sign them with the repository's own RSA key, stored
// sealed with the server's secrets key. Remote repositories pass the upstream's signed indexes through unchanged
// (any path depth: <dir>/<arch>/APKINDEX.tar.gz).
//
// The repository stores:
//
//	<branch>/<comp>/<arch>/<name>-<version>.apk   a package (arch "noarch" for noarch packages), with its index entry
//	<dir>/<arch>/APKINDEX.tar.gz                  a remote's cached upstream index
//	_apk/key, _apk/trusted/<key name>             the signing key; a remote's trusted keys
package apk

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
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
const Name = "apk"

// dirMeta holds the signing key and a remote's trusted keys.
const dirMeta = "_apk"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// segRE accepts branch and component names (v3.20, edge, main, community, testing).
var segRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)

// keyFileRE accepts apk key file names (alpine-devel@lists.alpinelinux.org-6165ee59.rsa.pub).
var keyFileRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9@._+-]{0,127}\.rsa\.pub$`)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show packages, not the keys.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// SealedFiles implements format.Sealer: the signing key is stored sealed.
func (Format) SealedFiles() []format.SealedFile {
	return []format.SealedFile{{Path: keyPath, Lock: keyLock}}
}

// keyLock names the lock under which a repository's signing key is created (and re-wrapped).
func keyLock(repository string) []string { return []string{Name, "key", repository} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, indexes: map[string]*genIndex{}, checkIdx: map[int64]*checksumIdx{}, parsed: map[string]*parsedIdx{}}
}

func init() {
	// Keys and a remote's cached indexes are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a package's newest versions in each branch and repository, and architecture.
	cleanup.RegisterScope("apk", cleanup.DistroScope)
	// The distribution setting places packages for the vulnerability gate; packages under a release branch are
	// placed by it (local.go).
	repo.RegisterDistributions(Name, repo.Distributions{
		Usage:    "alpine:<release> (v3.18)",
		Example:  "alpine:v3.18",
		Note:     "apk packages under a release branch such as v3.18/ are checked without it",
		Families: []repo.DistroFamily{{ID: "alpine", Release: regexp.MustCompile(`^v?\d+\.\d+$`)}},
	})
}

type handler struct {
	svc *format.Services

	mu       sync.Mutex
	keys     sync.Map               // signing keys, by repository ID
	indexes  map[string]*genIndex   // generated indexes, by their inputs (and caller, if filtered)
	checkIdx map[int64]*checksumIdx // remotes' package checksums, by repository ID
	parsed   map[string]*parsedIdx  // parsed upstream indexes, by digest
	seq      int
	building singleflight.Group // index and checksum builds, by their key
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
	last := segs[len(segs)-1]
	switch {
	case len(segs) == 2 && segs[0] == "keys" && get:
		h.key(w, r, rp, segs[1])
	case len(segs) == 2 && segs[0] == "trusted" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		h.trusted(w, r, rp, segs[1])
	case len(segs) >= 2 && last == "APKINDEX.tar.gz" && get:
		h.index(w, r, rp, strings.Join(segs[:len(segs)-1], "/"))
	case len(segs) >= 2 && strings.HasSuffix(last, ".apk") && get:
		h.download(w, r, rp, rest)
	case len(segs) == 4 && strings.HasSuffix(last, ".apk") && r.Method == http.MethodDelete:
		h.delete(w, r, rp, rest)
	case len(segs) == 3 && strings.HasSuffix(last, ".apk") && r.Method == http.MethodPut:
		h.upload(w, r, rp, segs[0], segs[1])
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

// members returns the apk members of a virtual repository the caller may read somewhere in.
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

// allMembers returns the apk members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps keys and a remote's cached indexes whatever the cleanup rules say: they are not packages
// (and packages are checked against the cached indexes).
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") || strings.HasSuffix(it.Path, "/APKINDEX.tar.gz") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
