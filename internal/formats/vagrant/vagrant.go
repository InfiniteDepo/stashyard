// SPDX-License-Identifier: Apache-2.0

// Package vagrant serves Vagrant boxes through the Vagrant Cloud API (version 2), as vagrant uses it with
// VAGRANT_SERVER_URL set to /vagrant/<repo>:
//
//	GET  /vagrant/<repo>/api/v2/vagrant/<org>/<name>                     a box's metadata (vagrant box add)
//	GET  /vagrant/<repo>/boxes/<org>/<name>/<version>/<provider>/<arch>.box   a box file
//	GET  /vagrant/<repo>/api/v2/authenticate                             the caller (vagrant cloud)
//	GET  /vagrant/<repo>/api/v2/user/<org>                               an organization's boxes
//	POST /vagrant/<repo>/api/v2/boxes                                    create a box (local)
//	     /vagrant/<repo>/api/v2/box/<org>/<name>[/versions|/version/<v>[/release|/revoke|/providers|
//	                                    /provider/<provider>/<arch>[/upload[/direct]]]]   boxes, versions, providers
//	PUT  /vagrant/<repo>/upload/<token>                                  a box file's upload (the URL the API gives)
//
// vagrant sends an API key as a bearer token (VAGRANT_CLOUD_TOKEN).
package vagrant

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"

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
const Name = "vagrant"

// dirMeta holds boxes' documents and a remote's cached metadata.
const dirMeta = "_vagrant"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// nameRE is an organization or box name.
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	// versionRE is a box version, as Gem::Version reads it.
	versionRE = regexp.MustCompile(`^[0-9]+(\.[0-9A-Za-z]+){0,7}(-[0-9A-Za-z.]+)?$`)
	// providerRE is a provider name, and archRE an architecture.
	providerRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,63}$`)
	archRE     = regexp.MustCompile(`^[a-z0-9][a-z0-9_]{0,31}$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show box files, not documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Box documents and a remote's cached metadata are not box files: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps a box's versions per provider and architecture, so a newer version for one never deletes the
	// only box for another.
	cleanup.RegisterScope("vagrant", boxScope)
}

// boxScope is the provider and architecture of a box at <org>/<name>/<version>/<provider>/<architecture>.box.
func boxScope(p string, _ packageurl.PackageURL) []string {
	return []string{path.Base(path.Dir(p)), path.Base(p)}
}

type handler struct {
	svc *format.Services
}

// box names a box. Names are case-insensitive, as Vagrant Cloud's are: newBox lower-cases them, so Acme/Base and
// acme/base are one box (and a local one hides a remote's of either case).
type box struct{ org, name string }

func newBox(org, name string) box { return box{strings.ToLower(org), strings.ToLower(name)} }

func (b box) String() string { return b.org + "/" + b.name }

// prefix is the folder of the box's files, which permissions are checked on.
func (b box) prefix() string { return b.org + "/" + b.name + "/" }

func (b box) docPath() string { return dirMeta + "/boxes/" + b.org + "/" + b.name + ".json" }

// filePath is where a provider's box file is stored.
func (b box) filePath(version, provider, arch string) string {
	return b.prefix() + version + "/" + provider + "/" + arch + ".box"
}

func (b box) purl(version string) string {
	return "pkg:vagrant/" + b.org + "/" + b.name + "@" + version
}

func validBox(org, name string) bool { return nameRE.MatchString(org) && nameRE.MatchString(name) }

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
	segs := strings.Split(strings.Trim(rest, "/"), "/")
	notFound := fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path)
	switch {
	case len(segs) == 2 && segs[0] == "upload":
		if r.Method != http.MethodPut {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		h.upload(w, r, rp, segs[1])
	case len(segs) == 6 && segs[0] == "boxes" && strings.HasSuffix(segs[5], ".box"):
		b, v, p, a := newBox(segs[1], segs[2]), segs[3], segs[4], strings.TrimSuffix(segs[5], ".box")
		switch {
		case !validBox(b.org, b.name) || !versionRE.MatchString(v) || !providerRE.MatchString(p) || !archRE.MatchString(a):
			h.fail(w, notFound)
		case !get:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		default:
			h.download(w, r, rp, b, v, p, a)
		}
	case len(segs) >= 3 && segs[0] == "api" && segs[1] == "v2":
		h.api(w, r, rp, segs[2:])
	default:
		h.fail(w, notFound)
	}
}

// api routes the Vagrant Cloud API.
func (h *handler) api(w http.ResponseWriter, r *http.Request, rp *repo.Repository, segs []string) {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	method := func(handlers map[string]func()) {
		m := r.Method
		if m == http.MethodHead {
			m = http.MethodGet
		}
		if f, ok := handlers[m]; ok {
			f()
			return
		}
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
	}
	notFound := fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path)
	switch {
	case len(segs) == 1 && segs[0] == "authenticate" && get:
		h.authenticate(w, r)
		return
	case len(segs) == 2 && segs[0] == "user" && nameRE.MatchString(segs[1]) && get:
		h.organization(w, r, rp, strings.ToLower(segs[1]))
		return
	case len(segs) == 1 && segs[0] == "boxes" && r.Method == http.MethodPost:
		h.createBox(w, r, rp)
		return
	case len(segs) == 3 && segs[0] == "vagrant" && validBox(segs[1], segs[2]) && get:
		h.metadata(w, r, rp, newBox(segs[1], segs[2]))
		return
	case len(segs) < 3 || segs[0] != "box" || !validBox(segs[1], segs[2]):
		h.fail(w, notFound)
		return
	}
	b, rest := newBox(segs[1], segs[2]), segs[3:]
	switch {
	case len(rest) == 0:
		method(map[string]func(){
			http.MethodGet:    func() { h.getBox(w, r, rp, b) },
			http.MethodPut:    func() { h.updateBox(w, r, rp, b) },
			http.MethodDelete: func() { h.deleteBox(w, r, rp, b) },
		})
	case len(rest) == 1 && rest[0] == "versions":
		method(map[string]func(){http.MethodPost: func() { h.createVersion(w, r, rp, b) }})
	case len(rest) >= 2 && rest[0] == "version" && versionRE.MatchString(rest[1]):
		v, rest := rest[1], rest[2:]
		switch {
		case len(rest) == 0:
			method(map[string]func(){
				http.MethodGet:    func() { h.getVersion(w, r, rp, b, v) },
				http.MethodPut:    func() { h.updateVersion(w, r, rp, b, v) },
				http.MethodDelete: func() { h.deleteVersion(w, r, rp, b, v) },
			})
		case len(rest) == 1 && (rest[0] == "release" || rest[0] == "revoke"):
			method(map[string]func(){http.MethodPut: func() { h.setStatus(w, r, rp, b, v, rest[0]) }})
		case len(rest) == 1 && rest[0] == "providers":
			method(map[string]func(){http.MethodPost: func() { h.createProvider(w, r, rp, b, v) }})
		case len(rest) >= 3 && rest[0] == "provider" && providerRE.MatchString(rest[1]) && archRE.MatchString(rest[2]):
			p, a, rest := rest[1], rest[2], rest[3:]
			switch {
			case len(rest) == 0:
				method(map[string]func(){
					http.MethodGet:    func() { h.getProvider(w, r, rp, b, v, p, a) },
					http.MethodPut:    func() { h.updateProvider(w, r, rp, b, v, p, a) },
					http.MethodDelete: func() { h.deleteProvider(w, r, rp, b, v, p, a) },
				})
			case rest[0] == "upload" && (len(rest) == 1 || (len(rest) == 2 && rest[1] == "direct")):
				method(map[string]func(){http.MethodGet: func() { h.uploadURL(w, r, rp, b, v, p, a) }})
			default:
				h.fail(w, notFound)
			}
		default:
			h.fail(w, notFound)
		}
	default:
		h.fail(w, notFound)
	}
}

func (h *handler) baseURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

// fail answers with the status httpx gives err, as Vagrant Cloud does: {"errors": [...]}, which vagrant shows.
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
	writeJSON(w, status, map[string]any{"errors": []string{msg}, "success": false})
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

// allMembers returns the vagrant members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where boxes are created and uploaded: the repository itself if local, or a virtual
// repository's default deploy target.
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local vagrant repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

// authorizeAll checks an action on each repository, first anywhere and then on p.
func (h *handler) authorizeAll(r *http.Request, rps []*repo.Repository, p string, action auth.Action) error {
	for _, res := range []string{"", p} {
		for _, x := range rps {
			if err := h.svc.Auth.Authorize(r, x, res, action); err != nil {
				return err
			}
		}
	}
	return nil
}

// protectMetadata keeps box documents and a remote's cached metadata whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
