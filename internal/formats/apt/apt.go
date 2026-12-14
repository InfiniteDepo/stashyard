// SPDX-License-Identifier: Apache-2.0

// Package apt is the Debian/Ubuntu apt repository format, with local, remote (a caching proxy of a Debian or
// Ubuntu archive or any apt repository) and virtual repositories:
//
//	GET    /apt/<repo>/key.gpg, key.asc                                 the repository's signing key (local, virtual)
//	GET    /apt/<repo>/dists/<dist>/InRelease, Release, Release.gpg     signed release files
//	GET    /apt/<repo>/dists/<dist>/<comp>/binary-<arch>/Packages[.gz]  package indexes
//	GET    /apt/<repo>/pool/...                                         packages
//	PUT    /apt/<repo>/upload/<dist>/<comp>/<file>.deb                  upload a package (local, virtual)
//	DELETE /apt/<repo>/pool/<path>.deb                                  delete a package (local, virtual)
//	PUT    /apt/<repo>/trusted.gpg, DELETE                              the upstream's keys (remote; manage)
//
// Local and virtual repositories generate their indexes and sign them with a key derived from the server's
// secrets key, the same on every node. Remote repositories pass the upstream's signed files through unchanged.
//
// The repository stores packages in a Debian pool, and a remote also caches the upstream's dists files:
//
//	pool/<comp>/<prefix>/<source>/<package>_<version>_<arch>.deb   a package, with its control file as metadata
//	dists/<dist>/...                                               a remote's cached release and index files
//	_apt/trusted.gpg                                               a remote's trusted keyring
package apt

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
const Name = "apt"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// distRE accepts distribution and component names (bookworm, jammy-updates, main, non-free-firmware).
	distRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// archRE accepts Debian architecture names (amd64, arm64, all, armhf, ppc64el).
	archRE = regexp.MustCompile(`^[a-z0-9][a-z0-9-]{0,31}$`)
	// packageRE and versionRE accept Debian package names and versions (Debian Policy 5.6.1, 5.6.12).
	packageRE = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]{1,127}$`)
	versionRE = regexp.MustCompile(`^([0-9]+:)?[0-9][A-Za-z0-9.+~-]{0,127}$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show the pool, not a remote's cached dists files.
func (Format) HiddenFolders() []string { return []string{"dists", dirMeta} }

// SeedFile implements format.Seeder: a replica keeps its home's signing seed, to sign as its home does.
func (Format) SeedFile() format.SealedFile { return format.SealedFile{Path: seedPath, Lock: seedLock} }

// SealedFiles implements format.Sealer: the seed file a replica keeps is sealed with the secrets key.
func (f Format) SealedFiles() []format.SealedFile { return []format.SealedFile{f.SeedFile()} }

// seedLock names the lock under which a replica's seed file is written (and re-wrapped).
func seedLock(repository string) []string { return []string{Name, "seed", repository} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, dists: map[string]*distFiles{}, pools: map[int64]*poolIdx{}}
}

func init() {
	// A remote's cached release and index files are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a package's newest versions in each distribution and component, and architecture.
	cleanup.RegisterScope("deb", cleanup.DistroScope)
	// The distribution setting places packages for the vulnerability gate.
	repo.RegisterDistributions(Name, repo.Distributions{
		Usage:   "debian:<release> (12 or bookworm) or ubuntu:<release> (22.04)",
		Example: "debian:12 or ubuntu:22.04",
		Families: []repo.DistroFamily{
			{ID: "debian", Release: regexp.MustCompile(`^(\d{1,2}|buster|bullseye|bookworm|trixie|forky)$`)},
			{ID: "ubuntu", Release: regexp.MustCompile(`^\d{2}\.\d{2}$`)},
		},
	})
}

type handler struct {
	svc *format.Services

	mu       sync.Mutex
	keys     sync.Map              // signing keys, by repository ID
	dists    map[string]*distFiles // generated distributions, by their inputs (and caller, if filtered)
	seq      int
	pools    map[int64]*poolIdx // remotes' pool indexes, by repository ID
	building singleflight.Group // distribution and pool index builds, by their key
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
	case rest == "trusted.gpg" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		h.trusted(w, r, rp)
	case (rest == "key.gpg" || rest == "key.asc") && get:
		h.key(w, r, rp, rest == "key.asc")
	case segs[0] == "dists" && len(segs) >= 3 && get:
		h.dist(w, r, rp, segs[1], strings.Join(segs[2:], "/"))
	case segs[0] == "pool" && len(segs) >= 2 && get:
		h.download(w, r, rp, rest)
	case segs[0] == "pool" && len(segs) >= 2 && r.Method == http.MethodDelete:
		h.delete(w, r, rp, rest)
	case segs[0] == "upload" && len(segs) == 4 && r.Method == http.MethodPut:
		h.upload(w, r, rp, segs[1], segs[2], segs[3])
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

// members returns the apt members of a virtual repository the caller may read somewhere in.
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

// allMembers returns the apt members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps a remote's cached release files and keyring whatever the cleanup rules say: they are not
// packages. Other cached index files may go: they are fetched again, by the digest the Release lists, when needed.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		base := it.Path[strings.LastIndex(it.Path, "/")+1:]
		release := strings.HasPrefix(it.Path, "dists/") && (base == "InRelease" || base == "Release" || base == "Release.gpg")
		// Packages files stay too: they are what pool files are checked against (one copy per path, replaced when
		// the Release changes).
		if release || packagesPathRE.MatchString(it.Path) || strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
