// SPDX-License-Identifier: Apache-2.0

// Package ansible serves Ansible collections through the Galaxy API (version 3), as ansible-galaxy uses it with a
// server URL of /ansible/<repo>/ (the API is served there and under api/):
//
//	GET    /ansible/<repo>/api/                                               the API root (its versions)
//	GET    /ansible/<repo>/api/v3/collections/<ns>/<name>/                    a collection
//	GET    /ansible/<repo>/api/v3/collections/<ns>/<name>/versions/           its versions (paged: limit, offset)
//	GET    /ansible/<repo>/api/v3/collections/<ns>/<name>/versions/<v>/       a version: its archive, SHA-256, dependencies
//	DELETE /ansible/<repo>/api/v3/collections/<ns>/<name>/versions/<v>/       delete a version (local)
//	POST   /ansible/<repo>/api/v3/artifacts/collections/                      ansible-galaxy collection publish (multipart)
//	GET    /ansible/<repo>/api/v3/imports/collections/<id>/                   a publish's outcome
//	GET    /ansible/<repo>/download/<ns>-<name>-<v>.tar.gz                    a version's archive
//
// ansible-galaxy sends an API key as "Authorization: Token <key>".
package ansible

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
const Name = "ansible"

// dirMeta holds publishes' outcomes and a remote's cached documents.
const dirMeta = "_ansible"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// nameRE is a namespace or collection name: lowercase letters, digits and underscores, starting with a letter.
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// versionRE is a semantic version, as Galaxy requires.
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show archives, not publish records or cached documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Publish records and a remote's cached documents are not collections: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a collection's newest versions per folder, which names the collection.
	cleanup.RegisterScope("ansible", cleanup.DistroScope)
}

type handler struct {
	svc *format.Services
}

// coll names a collection.
type coll struct{ ns, name string }

func (c coll) String() string { return c.ns + "." + c.name }

func (c coll) filename(version string) string { return c.ns + "-" + c.name + "-" + version + ".tar.gz" }

// archivePath is where a version's archive is stored.
func (c coll) archivePath(version string) string {
	return c.ns + "/" + c.name + "/" + c.filename(version)
}

func (c coll) purl(version string) string {
	return "pkg:ansible/" + c.ns + "/" + c.name + "@" + version
}

// parseFilename splits <ns>-<name>-<version>.tar.gz (names have no "-").
func parseFilename(f string) (coll, string, bool) {
	base, ok := strings.CutSuffix(f, ".tar.gz")
	parts := strings.SplitN(base, "-", 3)
	if !ok || len(parts) != 3 || !nameRE.MatchString(parts[0]) || !nameRE.MatchString(parts[1]) || !versionRE.MatchString(parts[2]) {
		return coll{}, "", false
	}
	return coll{parts[0], parts[1]}, parts[2], true
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// ansible-galaxy sends "Token <key>"; the server takes keys as bearer tokens.
	if k, ok := strings.CutPrefix(r.Header.Get("Authorization"), "Token "); ok {
		r.Header.Set("Authorization", "Bearer "+strings.TrimSpace(k))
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
	if f, ok := strings.CutPrefix(rest, "download/"); ok {
		c, v, ok := parseFilename(f)
		switch {
		case !ok:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.download(w, r, rp, c, v)
		}
		return
	}
	// ansible-galaxy takes the server URL as the API root if it answers as one, else <url>/api/: both are served.
	api := strings.TrimPrefix(rest, "api/")
	if api == "api" {
		api = ""
	}
	segs := strings.Split(strings.Trim(api, "/"), "/")
	collection := func() (coll, bool) {
		c := coll{segs[2], segs[3]}
		return c, nameRE.MatchString(c.ns) && nameRE.MatchString(c.name)
	}
	switch {
	case strings.Trim(api, "/") == "" && get:
		writeJSON(w, http.StatusOK, map[string]any{"available_versions": map[string]string{"v3": "v3/"}})
	case len(segs) == 3 && segs[0] == "v3" && segs[1] == "artifacts" && segs[2] == "collections" && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case len(segs) == 4 && segs[0] == "v3" && segs[1] == "imports" && segs[2] == "collections" && get:
		h.importTask(w, r, rp, segs[3])
	case len(segs) >= 4 && segs[0] == "v3" && segs[1] == "collections":
		c, ok := collection()
		isVersion := len(segs) == 6 && segs[4] == "versions" && versionRE.MatchString(segs[5])
		switch {
		case !ok || (len(segs) != 4 && (len(segs) != 5 || segs[4] != "versions") && !isVersion):
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		case isVersion && r.Method == http.MethodDelete:
			h.delete(w, r, rp, c, segs[5])
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		case len(segs) == 4:
			h.collection(w, r, rp, c)
		case len(segs) == 5:
			h.versions(w, r, rp, c)
		default:
			h.version(w, r, rp, c, segs[5])
		}
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// apiURL is the repository's API root.
func (h *handler) apiURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name + "/api/"
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// galaxyError is an error in the Galaxy API's form, which ansible-galaxy shows.
type galaxyError struct {
	Status string `json:"status"`
	Code   string `json:"code"`
	Title  string `json:"title"`
	Detail string `json:"detail"`
}

// fail answers with the status httpx gives err, in the Galaxy API's error form.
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
		w.Header().Set("WWW-Authenticate", `Bearer realm="stashyard"`)
	}
	code := strings.ReplaceAll(strings.ToLower(http.StatusText(status)), " ", "_")
	writeJSON(w, status, map[string]any{"errors": []galaxyError{{Status: fmt.Sprint(status), Code: code,
		Title: http.StatusText(status), Detail: msg}}})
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

// members returns the ansible members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out
}

// allMembers returns the ansible members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local ansible repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

// protectMetadata keeps publish records and a remote's cached documents whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
