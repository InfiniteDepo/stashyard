// SPDX-License-Identifier: Apache-2.0

// Package terraform serves Terraform modules (the module registry protocol) and providers (the provider network
// mirror protocol):
//
//	GET    /.well-known/terraform.json                                        service discovery (modules.v1)
//	GET    /terraform/v1/modules/<repo>__<ns>/<name>/<system>/versions        a module's versions
//	GET    /terraform/v1/modules/<repo>__<ns>/<name>/<system>/<v>/download    204, X-Terraform-Get: its archive
//	GET    /terraform/<repo>/modules/<ns>/<name>/<system>/<v>.tar.gz           a module archive (or .zip)
//	PUT    /terraform/<repo>/modules/<ns>/<name>/<system>/<v>.tar.gz           upload a module archive (or .zip)
//	DELETE /terraform/<repo>/modules/<ns>/<name>/<system>/<v>.tar.gz
//	GET    /terraform/<repo>/providers/<host>/<ns>/<type>/index.json           a provider's versions (mirror)
//	GET    /terraform/<repo>/providers/<host>/<ns>/<type>/<v>.json             a version's archives (mirror)
//	GET    /terraform/<repo>/providers/<host>/<ns>/<type>/<file>.zip           a provider archive
//	PUT    /terraform/<repo>/providers/<host>/<ns>/<type>/<file>.zip           upload terraform-provider-<type>_<v>_<os>_<arch>.zip
//	DELETE /terraform/<repo>/providers/<host>/<ns>/<type>/<file>.zip
package terraform

import (
	"context"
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
const Name = "terraform"

// dirMeta holds a remote's cached registry documents.
const dirMeta = "_terraform"

// repoSep separates the repository from the namespace in a module address (registry.example.org/<repo>__<ns>/...),
// since Terraform finds a registry by host name alone.
const repoSep = "__"

const maxVirtualDepth = 5

var (
	// partRE is a namespace, module name, provider type or system (Terraform's rule, at most 64 characters).
	partRE    = regexp.MustCompile(`^[0-9A-Za-z](?:[0-9A-Za-z_-]{0,62}[0-9A-Za-z])?$`)
	versionRE = regexp.MustCompile(`^v?[0-9]+\.[0-9]+\.[0-9]+(?:-[0-9A-Za-z.-]+)?(?:\+[0-9A-Za-z.-]+)?$`)
	hostRE    = regexp.MustCompile(`^[a-z0-9]([a-z0-9.-]{0,251}[a-z0-9])?(:[0-9]{1,5})?$`)
	// providerFileRE is a provider archive's name: terraform-provider-<type>_<version>_<os>_<arch>.zip.
	providerFileRE = regexp.MustCompile(`^terraform-provider-([0-9A-Za-z_-]+)_([^_]+)_([a-z0-9]+)_([a-z0-9]+)\.zip$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show archives, not cached registry documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// RootPatterns implements format.RootMounter: Terraform discovers a registry at the host's root.
func (Format) RootPatterns() []string { return []string{"/.well-known/terraform.json"} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps the newest versions per folder, architecture and operating system: a module's folder names its
	// system, a provider's its registry, and a provider has a build per architecture and operating system.
	cleanup.RegisterScope("terraform", cleanup.DistroScope)
}

type handler struct {
	svc *format.Services
}

// module is a module address within a repository.
type module struct{ ns, name, system string }

func (m module) path() string { return m.ns + "/" + m.name + "/" + m.system }

// provider is a provider address within a repository: its origin registry's host, namespace and type.
type provider struct{ host, ns, typ string }

func (p provider) path() string { return p.host + "/" + p.ns + "/" + p.typ }

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	if r.URL.Path == "/.well-known/terraform.json" {
		if !get {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
			return
		}
		httpx.JSON(w, http.StatusOK, map[string]string{"modules.v1": "/" + Name + "/v1/modules/"})
		return
	}
	segs := strings.Split(strings.TrimPrefix(r.URL.Path, "/"), "/")
	if len(segs) >= 2 && segs[0] == "v1" && segs[1] == "modules" && get {
		h.moduleAPI(w, r, segs[2:])
		return
	}
	rp, err := h.svc.Repos.Get(r.Context(), segs[0])
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, segs[0])
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	switch {
	case len(segs) == 6 && segs[1] == "modules":
		m := module{strings.ToLower(segs[2]), strings.ToLower(segs[3]), strings.ToLower(segs[4])}
		version, ext, ok := moduleFile(segs[5])
		if !ok || !m.valid() {
			break
		}
		switch {
		case get:
			h.moduleArchive(w, r, rp, m, version, ext)
		case r.Method == http.MethodPut:
			h.uploadModule(w, r, rp, m, version, ext)
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, "modules/"+m.path()+"/"+segs[5])
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
		return
	case len(segs) == 6 && segs[1] == "providers":
		p := provider{strings.ToLower(segs[2]), strings.ToLower(segs[3]), strings.ToLower(segs[4])}
		if !p.valid() {
			break
		}
		file := canonicalProviderFile(segs[5])
		switch {
		case get && file == "index.json":
			h.providerIndex(w, r, rp, p)
		case get && strings.HasSuffix(file, ".json"):
			h.providerVersion(w, r, rp, p, strings.TrimSuffix(file, ".json"))
		case get && strings.HasSuffix(file, ".zip"):
			h.providerArchive(w, r, rp, p, file)
		case r.Method == http.MethodPut && strings.HasSuffix(file, ".zip"):
			h.uploadProvider(w, r, rp, p, file)
		case r.Method == http.MethodDelete && strings.HasSuffix(file, ".zip"):
			h.delete(w, r, rp, "providers/"+p.path()+"/"+file)
		default:
			h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		}
		return
	}
	h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
}

func (m module) valid() bool {
	return partRE.MatchString(m.ns) && partRE.MatchString(m.name) && partRE.MatchString(m.system)
}

func (p provider) valid() bool {
	return hostRE.MatchString(p.host) && partRE.MatchString(p.ns) && partRE.MatchString(p.typ)
}

// canonicalProviderFile lowercases the provider type in a provider archive's name: registry names are
// case-insensitive, so terraform-provider-Widget_1.0.0_linux_amd64.zip is terraform-provider-widget_....
func canonicalProviderFile(file string) string {
	m := providerFileRE.FindStringSubmatch(file)
	if m == nil {
		return file
	}
	return "terraform-provider-" + strings.ToLower(m[1]) + "_" + m[2] + "_" + m[3] + "_" + m[4] + ".zip"
}

// moduleFile splits a module archive's file name into its version and extension.
func moduleFile(f string) (version, ext string, ok bool) {
	for _, e := range []string{".tar.gz", ".zip"} {
		if v, found := strings.CutSuffix(f, e); found && versionRE.MatchString(v) {
			return v, e, true
		}
	}
	return "", "", false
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

// allMembers returns the terraform members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
