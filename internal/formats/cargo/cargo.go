// SPDX-License-Identifier: Apache-2.0

// Package cargo is the Cargo registry format (sparse index), with local, remote (a caching proxy of crates.io or
// any sparse registry) and virtual repositories:
//
//	GET    /cargo/<repo>/index/config.json                       registry configuration
//	GET    /cargo/<repo>/index/<prefix>/<name>                   a crate's index file
//	PUT    /cargo/<repo>/api/v1/crates/new                       publish
//	DELETE /cargo/<repo>/api/v1/crates/<name>/<version>/yank     yank
//	PUT    /cargo/<repo>/api/v1/crates/<name>/<version>/unyank   unyank
//	GET    /cargo/<repo>/api/v1/crates/<name>/<version>/download download
//	GET    /cargo/<repo>/api/v1/crates?q=                        search
//
// Crate folders are folded names (lower case, "_" as "-": crates.io treats foo_bar and Foo-Bar as one crate);
// versions are stored without build metadata:
//
//	<folded>/<version>/<folded>-<version>.crate   a version, with its index entry as metadata
//	<lower-case name>/_cargo/index                a remote's cached index file
//	_cargo/config.json                        a remote's cached upstream configuration
package cargo

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"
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
const Name = "cargo"

// dirMeta holds a remote's cached documents: the configuration at the root, a crate's index file in its folder.
const dirMeta = "_cargo"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// nameRE accepts crate names as crates.io does. They start with a letter, so no name is the metadata folder.
var nameRE = regexp.MustCompile(`^[A-Za-z][A-Za-z0-9_-]{0,63}$`)

func validName(n string) bool { return nameRE.MatchString(n) }

// version returns a semantic version without its build metadata, which does not distinguish versions. ok is false
// if v is not a semantic version.
func version(v string) (string, bool) {
	core, _, _ := strings.Cut(v, "+")
	if len(v) > 128 || !semver.IsValid("v"+v) || semver.Canonical("v"+core) != "v"+core {
		return "", false
	}
	return core, true
}

func compareVersions(a, b string) int { return semver.Compare("v"+a, "v"+b) }

// indexPath is where a crate's index file is, below index/: 1/<n>, 2/<n>, 3/<c>/<n> or <ab>/<cd>/<n>, in lower case.
func indexPath(name string) string {
	n := strings.ToLower(name)
	switch len(n) {
	case 1, 2:
		return fmt.Sprintf("%d/%s", len(n), n)
	case 3:
		return "3/" + n[:1] + "/" + n
	}
	return n[:2] + "/" + n[2:4] + "/" + n
}

// fold is a crate's folder: its name in lower case with "_" as "-", which crates.io also treats as one name. Local
// hosting (dependency confusion), permissions and include and exclude patterns all see folded names.
func fold(name string) string { return strings.ReplaceAll(strings.ToLower(name), "_", "-") }

func cratePath(name, ver string) string {
	n := fold(name)
	return n + "/" + ver + "/" + n + "-" + ver + ".crate"
}

func purlOf(name, ver string) string {
	return packageurl.NewPackageURL("cargo", "", name, ver, nil, "").ToString()
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show crates, not cached documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Cached documents are not versions: cleanup rules never delete them.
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
	case rest == "index/config.json" && get:
		h.config(w, r, rp)
	case segs[0] == "index" && len(segs) >= 3 && get:
		h.index(w, r, rp, strings.Join(segs[1:], "/"))
	case rest == "api/v1/crates/new" && r.Method == http.MethodPut:
		h.publish(w, r, rp)
	case rest == "api/v1/crates" && get:
		h.search(w, r, rp)
	case len(segs) == 6 && segs[0] == "api" && segs[1] == "v1" && segs[2] == "crates":
		name, ver, action := segs[3], segs[4], segs[5]
		switch {
		case action == "download" && get:
			h.download(w, r, rp, name, ver)
		case action == "yank" && r.Method == http.MethodDelete:
			h.yank(w, r, rp, name, ver, true)
		case action == "unyank" && r.Method == http.MethodPut:
			h.yank(w, r, rp, name, ver, false)
		default:
			h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		}
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// authorize checks the caller's permission on a crate's (folded) folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, name string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, fold(name)+"/", action)
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// fail writes an error in the registry API's form, which cargo shows: {"errors":[{"detail":"..."}]}.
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
	type detail struct {
		Detail string `json:"detail"`
	}
	httpx.JSON(w, status, map[string][]detail{"errors": {{Detail: msg}}})
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// members returns the Cargo members of a virtual repository the caller may read the crate in (any crate if name
// is empty: the caller may read somewhere in the member).
func (h *handler) members(r *http.Request, rp *repo.Repository, name string, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if name != "" && h.authorize(r, m, name, auth.Read) != nil {
			continue
		}
		if name == "" && h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// allMembers returns the Cargo members of a virtual repository, without regard to the caller's permissions.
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
// version of the crate, under any spelling of its name (foo-bar hosts foo_bar). It looks at every member, whatever
// the caller may read: remote versions of a crate hosted locally must stay hidden from callers who cannot see the
// local ones too (dependency confusion).
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, m.ID, fold(name)+"/", 2, "", 1)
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
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, m), name, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// protectMetadata keeps cached documents whatever the cleanup rules say: they are not versions.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if path.Base(path.Dir(it.Path)) == dirMeta {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
