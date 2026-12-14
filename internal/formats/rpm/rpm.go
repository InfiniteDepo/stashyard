// SPDX-License-Identifier: Apache-2.0

// Package rpm is the RPM repository format (dnf, yum, zypper), with local, remote (a caching proxy of an RPM
// repository such as a Rocky Linux or Fedora mirror) and virtual repositories. Any directory of a repository is a
// repository dnf can use (baseurl=https://registry.example.org/rpm/<repo>/<dir>), with its repodata/ below it:
//
//	GET    /rpm/<repo>/[<dir>/]repodata/repomd.xml            the repository metadata index (and .asc, its signature)
//	GET    /rpm/<repo>/[<dir>/]repodata/repomd.xml.key        the signing key (local, virtual)
//	GET    /rpm/<repo>/[<dir>/]repodata/<file>                primary, filelists, other (and an upstream's others)
//	GET    /rpm/<repo>/<path>.rpm                             a package
//	PUT    /rpm/<repo>/[<dir>/]<file>.rpm                     upload a package into a directory (local, virtual)
//	DELETE /rpm/<repo>/<path>.rpm                             delete a package (local, virtual)
//	PUT    /rpm/<repo>/trusted.gpg, DELETE                    the upstream's keyring (remote; manage)
//
// Local and virtual repositories generate the metadata of a directory from the packages stored below it (and, for
// a virtual repository, its remote members' metadata of the same directory) and sign repomd.xml with the
// repository's own key, derived from the server's secrets key. Remote repositories pass the upstream's repomd.xml
// through unchanged, and check the files it lists, and packages, against their checksums.
//
// The repository stores:
//
//	[<dir>/]<name>-<version>-<release>.<arch>.rpm   a package, with its metadata
//	[<dir>/]repodata/<file>                         a remote's cached metadata files
//	_rpm/trusted.gpg                                a remote's trusted keyring
package rpm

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
const Name = "rpm"

const (
	dirMeta     = "_rpm"
	trustedPath = dirMeta + "/trusted.gpg"
	repodataDir = "repodata"
	// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
	maxVirtualDepth = 5
	// maxDirDepth bounds a directory's depth.
	maxDirDepth = 8
)

// segRE accepts a directory's segments (el9, x86_64, 9.4, BaseOS).
var segRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]{0,99}$`)

// validDir reports whether dir ("" for the repository's root) can hold packages and repodata.
func validDir(dir string) bool {
	if dir == "" {
		return true
	}
	segs := strings.Split(dir, "/")
	if len(segs) > maxDirDepth {
		return false
	}
	for _, s := range segs {
		if !segRE.MatchString(s) || s == repodataDir {
			return false
		}
	}
	return segs[0] != dirMeta
}

// join joins a directory and a name below it.
func join(dir, name string) string {
	if dir == "" {
		return name
	}
	return dir + "/" + name
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show packages, not the keyring.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// SeedFile implements format.Seeder: a replica keeps its home's signing seed, to sign as its home does.
func (Format) SeedFile() format.SealedFile { return format.SealedFile{Path: seedPath, Lock: seedLock} }

// SealedFiles implements format.Sealer: the seed file a replica keeps is sealed with the secrets key.
func (f Format) SealedFiles() []format.SealedFile { return []format.SealedFile{f.SeedFile()} }

// seedLock names the lock under which a replica's seed file is written (and re-wrapped).
func seedLock(repository string) []string { return []string{Name, "seed", repository} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, gens: map[string]*genRepo{}, pkgIdx: map[string]*pkgIndex{}}
}

func init() {
	// The keyring and a remote's cached metadata are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a package's newest versions in each repository directory, and architecture.
	cleanup.RegisterScope("rpm", cleanup.DistroScope)
	// The distribution setting places packages for the vulnerability gate.
	repo.RegisterDistributions(Name, repo.Distributions{
		Usage: "rocky:<major> (9), almalinux:<major> (9), rhel:<major> (9), amzn:<release> (2023), " +
			"sles:<release> (15.6) or opensuse-leap:<release> (15.6)",
		Example: "rocky:9 or almalinux:9",
		Note:    "rhel, amzn, sles and opensuse-leap packages are checked against the Trivy DB, when it is enabled",
		Families: []repo.DistroFamily{
			// As Rocky Linux's own advisories spell it.
			{ID: "rocky", Release: regexp.MustCompile(`^\d{1,2}$`), Namespace: "rocky-linux"},
			{ID: "almalinux", Release: regexp.MustCompile(`^\d{1,2}$`)},
			// The Trivy DB's (vulnerabilities.trivyDB).
			{ID: "rhel", Release: regexp.MustCompile(`^\d{1,2}$`), Namespace: "redhat"},
			{ID: "amzn", Release: regexp.MustCompile(`^(1|2|20\d\d)$`)},
			{ID: "sles", Release: regexp.MustCompile(`^\d{2}(\.\d)?$`), Namespace: "suse"},
			{ID: "opensuse-leap", Release: regexp.MustCompile(`^\d{2}\.\d$`), Namespace: "opensuse"},
		},
	})
}

type handler struct {
	svc *format.Services

	mu       sync.Mutex
	keys     sync.Map             // signing keys, by repository ID
	gens     map[string]*genRepo  // generated metadata, by inputs (and caller, if filtered)
	pkgIdx   map[string]*pkgIndex // remotes' package checksums, by primary digest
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
	last := segs[len(segs)-1]
	dirOf := func(n int) string { return strings.Join(segs[:len(segs)-n], "/") }
	switch {
	case rest == "trusted.gpg" && (r.Method == http.MethodPut || r.Method == http.MethodDelete):
		h.trusted(w, r, rp)
	case len(segs) >= 2 && segs[len(segs)-2] == repodataDir && get:
		h.repodata(w, r, rp, dirOf(2), last)
	case strings.HasSuffix(last, ".rpm") && get:
		h.download(w, r, rp, rest)
	case strings.HasSuffix(last, ".rpm") && r.Method == http.MethodPut:
		h.upload(w, r, rp, dirOf(1))
	case strings.HasSuffix(last, ".rpm") && r.Method == http.MethodDelete:
		h.delete(w, r, rp, rest)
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

// members returns the RPM members of a virtual repository the caller may read somewhere in.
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

// allMembers returns the RPM members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps the keyring and a remote's cached metadata whatever the cleanup rules say: they are not
// packages (and packages are checked against the cached metadata).
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") || strings.HasPrefix(it.Path, repodataDir+"/") ||
			strings.Contains(it.Path, "/"+repodataDir+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
