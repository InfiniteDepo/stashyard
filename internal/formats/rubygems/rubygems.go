// SPDX-License-Identifier: Apache-2.0

// Package rubygems is the RubyGems format, with local, remote (a caching proxy of rubygems.org or any gem server
// with the compact index) and virtual repositories, for gem and Bundler:
//
//	GET    /rubygems/<repo>/versions                          compact index: every gem and its versions
//	GET    /rubygems/<repo>/info/<gem>                        compact index: a gem's versions, dependencies, sha256
//	GET    /rubygems/<repo>/names                             compact index: gem names
//	GET    /rubygems/<repo>/specs.4.8.gz                      legacy index (also latest_specs, prerelease_specs)
//	GET    /rubygems/<repo>/quick/Marshal.4.8/<gem>.gemspec.rz  a version's specification
//	GET    /rubygems/<repo>/gems/<gem>.gem                    download
//	POST   /rubygems/<repo>/api/v1/gems                       gem push
//	DELETE /rubygems/<repo>/api/v1/gems/yank                  gem yank (removes the version)
//
// In the repository, a gem is a folder named by the gem:
//
//	<gem>/<gem>-<version>[-<platform>].gem       a version, with its specification as metadata
//	<gem>/_rubygems/info                         a remote's cached compact index entry
//	<gem>/_rubygems/<full name>.gemspec.rz       a remote's cached quick specification
//	_rubygems/versions, _rubygems/*specs.4.8.gz  a remote's cached indexes
package rubygems

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"slices"
	"strings"
	"sync"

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
const Name = "rubygems"

// dirMeta holds a remote's cached index documents: at the root for the whole index, in a gem's folder for its own.
const dirMeta = "_rubygems"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)
	// versionRE accepts canonical versions: RubyGems turns a hyphen into ".pre." (see canonicalVersion).
	versionRE  = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+)*$`)
	platformRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.-]*$`)
	letterRE   = regexp.MustCompile(`[A-Za-z]`)
)

func validName(s string) bool { return len(s) <= 128 && nameRE.MatchString(s) }

// canonicalVersion writes a version as Gem::Version does: 1.0-beta is 1.0.pre.beta. A hyphen would otherwise
// make 1.0-x86_64-linux of platform ruby the same file as 1.0 of platform x86_64-linux.
func canonicalVersion(v string) string { return strings.ReplaceAll(strings.TrimSpace(v), "-", ".pre.") }
func validVersion(s string) bool       { return len(s) <= 128 && versionRE.MatchString(s) }
func validPlatform(s string) bool      { return len(s) <= 64 && platformRE.MatchString(s) }

// prerelease reports whether a gem version is a prerelease: it has a letter (1.0.0.rc1, 2.0.0.pre).
func prerelease(v string) bool { return letterRE.MatchString(v) }

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show gems, not cached index documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Cached index documents are not versions: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
	mu  sync.Mutex
	// md5s remembers the MD5 of versions files by their inputs (see listing.inputs).
	md5s map[string]string
}

// purlOf is the package URL of a gem version.
func purlOf(name, version, platform string) string {
	var q packageurl.Qualifiers
	if platform != "" && platform != "ruby" {
		q = packageurl.QualifiersFromMap(map[string]string{"platform": platform})
	}
	return packageurl.NewPackageURL("gem", "", name, version, q, "").ToString()
}

// key is how the compact index names a version: version, or version-platform unless the platform is ruby.
func key(version, platform string) string {
	if platform == "" || platform == "ruby" {
		return version
	}
	return version + "-" + platform
}

// splitKey reads a compact index key back, splitting at the first hyphen as Bundler does.
func splitKey(k string) (version, platform string) {
	v, p, ok := strings.Cut(k, "-")
	if !ok {
		return k, "ruby"
	}
	return v, p
}

// candidate is a reading of a gem file's full name.
type candidate struct{ name, key string }

// candidates reads a full name (name-version[-platform]) as a gem name and a version key. Gem names may contain
// hyphens, so a full name can have several readings: each split where a valid version follows, shortest name
// first.
func candidates(full string) []candidate {
	var out []candidate
	for i := 1; i < len(full)-1; i++ {
		if full[i] != '-' || full[i+1] < '0' || full[i+1] > '9' || !validName(full[:i]) {
			continue
		}
		rest := full[i+1:]
		if validKey(rest) {
			out = append(out, candidate{full[:i], rest})
		}
	}
	return out
}

func validKey(k string) bool {
	if validVersion(k) {
		return true
	}
	for j := 1; j < len(k)-1; j++ {
		if k[j] == '-' && validVersion(k[:j]) && validPlatform(k[j+1:]) {
			return true
		}
	}
	return false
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
	case rest == "api/v1/gems" && r.Method == http.MethodPost:
		h.push(w, r, rp)
	case rest == "api/v1/gems/yank" && r.Method == http.MethodDelete:
		h.yank(w, r, rp)
	case rest == "versions" && get:
		h.versions(w, r, rp)
	case rest == "names" && get:
		h.names(w, r, rp)
	case len(segs) == 2 && segs[0] == "info" && get:
		h.info(w, r, rp, segs[1])
	case (rest == "specs.4.8.gz" || rest == "latest_specs.4.8.gz" || rest == "prerelease_specs.4.8.gz") && get:
		h.specs(w, r, rp, rest)
	case len(segs) == 3 && segs[0] == "quick" && segs[1] == "Marshal.4.8" && strings.HasSuffix(segs[2], ".gemspec.rz") && get:
		h.quick(w, r, rp, strings.TrimSuffix(segs[2], ".gemspec.rz"))
	case len(segs) == 2 && segs[0] == "gems" && strings.HasSuffix(segs[1], ".gem") && get:
		h.download(w, r, rp, strings.TrimSuffix(segs[1], ".gem"))
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// authorize checks the caller's permission on a gem's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, gem string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, gem+"/", action)
}

// readsEverything reports whether the caller may read every path of rp, so listings need no per-gem checks.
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

// members returns the RubyGems members of a virtual repository the caller may read the gem in (any gem if gem is
// empty: the caller may read the member's root).
func (h *handler) members(r *http.Request, rp *repo.Repository, gem string, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if gem != "" && h.authorize(r, m, gem, auth.Read) != nil {
			continue
		}
		if gem == "" && h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// allMembers returns the RubyGems members of a virtual repository, without regard to the caller's permissions.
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
// version of the gem. It looks at every member, whatever the caller may read: remote versions of a gem hosted
// locally must stay hidden from callers who cannot see the local ones too (dependency confusion).
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, gem string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, m.ID, gem+"/", 1, "", 1)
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
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, m), gem, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// protectMetadata keeps cached index documents whatever the cleanup rules say: they are not versions.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if path.Base(path.Dir(it.Path)) == dirMeta {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}

func sortedKeys[V any](m map[string]V) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	return keys
}
