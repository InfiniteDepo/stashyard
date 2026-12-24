// SPDX-License-Identifier: Apache-2.0

// Package puppet serves Puppet modules through the part of the Puppet Forge API (version 3) that puppet module
// install and r10k use, with a module repository URL of /puppet/<repo>:
//
//	GET    /puppet/<repo>/v3/releases?module=<owner>-<name>   a module's releases, newest first (paged: limit, offset)
//	GET    /puppet/<repo>/v3/releases/<owner>-<name>-<v>      a release: its metadata, file and checksums
//	GET    /puppet/<repo>/v3/modules/<owner>-<name>           a module: its current release and releases
//	GET    /puppet/<repo>/v3/files/<owner>-<name>-<v>.tar.gz  a release's file
//	POST   /puppet/<repo>/v3/releases                         publish a release (multipart "file", JSON {"file":
//	                                                          base64} as the puppet_forge gem sends it, or the file)
//	DELETE /puppet/<repo>/v3/releases/<owner>-<name>-<v>      delete a release (local)
//
// Clients append the API's paths, including its pagination links and file URIs, to the repository URL. puppet sends
// its forge_authorization setting, and r10k its authorization_token, as the Authorization header: "Bearer <key>".
//
// Storage layout:
//
//	<owner>/<name>/<owner>-<name>-<version>.tar.gz   a release's file (published, or a remote's cached copy)
//	_puppet/remote/<owner>-<name>.json               a remote's cached releases of a module
package puppet

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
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
const Name = "puppet"

// dirMeta holds a remote's cached documents.
const dirMeta = "_puppet"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// ownerRE is a Forge user name: letters and digits.
	ownerRE = regexp.MustCompile(`^[A-Za-z0-9]{1,64}$`)
	// nameRE is a module name: lowercase letters, digits and underscores, starting with a letter.
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// versionRE is a semantic version, as the Forge requires.
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show module files, not a remote's cached documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached documents are not modules: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a module's newest releases per folder, which names the module.
	cleanup.RegisterScope(Name, cleanup.DistroScope)
}

type handler struct {
	svc *format.Services
}

// mod names a module: <owner>-<name>.
type mod struct{ owner, name string }

func (m mod) String() string { return m.owner + "-" + m.name }

func (m mod) slug(version string) string { return m.String() + "-" + version }

func (m mod) filename(version string) string { return m.slug(version) + ".tar.gz" }

// archivePath is where a release's file is stored.
func (m mod) archivePath(version string) string {
	return m.owner + "/" + m.name + "/" + m.filename(version)
}

func (m mod) purl(version string) string {
	return "pkg:puppet/" + m.owner + "/" + m.name + "@" + version
}

// parseModule reads a module's full name, <owner>-<name> or <owner>/<name>. The owner is lowercased: the Forge
// ignores its case and answers with the lowercase form, so every path, cache key and check uses that one form.
func parseModule(s string) (mod, bool) {
	owner, name, ok := strings.Cut(strings.Replace(s, "/", "-", 1), "-")
	if !ok || !ownerRE.MatchString(owner) || !nameRE.MatchString(name) {
		return mod{}, false
	}
	return mod{strings.ToLower(owner), name}, true
}

// parseSlug reads a release's slug, <owner>-<name>-<version> (owners and names have no "-"), the owner lowercased.
func parseSlug(s string) (mod, string, bool) {
	parts := strings.SplitN(s, "-", 3)
	if len(parts) != 3 || !ownerRE.MatchString(parts[0]) || !nameRE.MatchString(parts[1]) || !versionRE.MatchString(parts[2]) {
		return mod{}, "", false
	}
	return mod{strings.ToLower(parts[0]), parts[1]}, parts[2], true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// A bare key (forge_authorization or authorization_token set to the key alone) is taken as a bearer token.
	if a := strings.TrimSpace(r.Header.Get("Authorization")); a != "" && !strings.Contains(a, " ") {
		r.Header.Set("Authorization", "Bearer "+a)
	}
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
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	switch {
	case len(segs) == 2 && segs[0] == "v3" && segs[1] == "releases" && get:
		h.listReleases(w, r, rp)
	case len(segs) == 2 && segs[0] == "v3" && segs[1] == "releases" && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case len(segs) == 3 && segs[0] == "v3" && segs[1] == "releases":
		m, v, ok := parseSlug(segs[2])
		switch {
		case !ok:
			h.fail(w, fmt.Errorf("%w: release %s", httpx.ErrNotFound, segs[2]))
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, m, v)
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.release(w, r, rp, m, v)
		}
	case len(segs) == 3 && segs[0] == "v3" && segs[1] == "modules":
		m, ok := parseModule(segs[2])
		switch {
		case !ok:
			h.fail(w, fmt.Errorf("%w: module %s", httpx.ErrNotFound, segs[2]))
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.module(w, r, rp, m)
		}
	case len(segs) == 3 && segs[0] == "v3" && segs[1] == "files":
		slug, isFile := strings.CutSuffix(segs[2], ".tar.gz")
		m, v, ok := parseSlug(slug)
		switch {
		case !isFile || !ok:
			h.fail(w, fmt.Errorf("%w: file %s", httpx.ErrNotFound, segs[2]))
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.download(w, r, rp, m, v)
		}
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

// fail answers with the status httpx gives err, in the Forge API's error form, whose message clients show.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	msg := httpx.Message(w, h.svc.Log, status, err)
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="stashyard"`)
	}
	writeJSON(w, status, map[string]any{"message": msg, "errors": []string{msg}})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// members returns the puppet members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out
}

// allMembers returns the puppet members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where a publish goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	switch rp.Kind {
	case repo.Local:
		return rp, nil
	case repo.Virtual:
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		t, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if t.Format != Name || t.Kind != repo.Local {
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local puppet repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept publishes", httpx.ErrMethod)
}

// protectMetadata keeps a remote's cached documents whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
