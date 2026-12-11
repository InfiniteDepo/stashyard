// SPDX-License-Identifier: Apache-2.0

// Package nuget is the NuGet v3 format, with local, remote (a caching proxy of nuget.org or any NuGet v3 feed)
// and virtual repositories, for dotnet, nuget and other NuGet clients:
//
//	GET    /nuget/<repo>/v3/index.json                                  service index
//	GET    /nuget/<repo>/v3-flatcontainer/<id>/index.json               versions (PackageBaseAddress)
//	GET    /nuget/<repo>/v3-flatcontainer/<id>/<ver>/<id>.<ver>.nupkg   download
//	GET    /nuget/<repo>/v3-flatcontainer/<id>/<ver>/<id>.nuspec        manifest
//	GET    /nuget/<repo>/v3/registration/<id>/index.json                registration (versions with metadata)
//	GET    /nuget/<repo>/v3/search?q=                                   search
//	PUT    /nuget/<repo>/api/v2/package                                 push (multipart, X-NuGet-ApiKey)
//	DELETE /nuget/<repo>/api/v2/package/<id>/<ver>                      delete a version (local)
//
// IDs and versions are lower case in URLs and in the repository; versions are normalized (1.0 is 1.0.0):
//
//	<id>/<ver>/<id>.<ver>.nupkg      a package, with its manifest as metadata
//	<id>/<ver>/<id>.nuspec           its manifest
//	<id>/_nuget/index.json           a remote's cached version list
//	_nuget/index.json                a remote's cached upstream service index
package nuget

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strconv"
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
const Name = "nuget"

// dirMeta holds a remote's cached documents: the service index at the root, a package's version list in its folder.
const dirMeta = "_nuget"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// idRE accepts package IDs. They cannot start with "_", so no ID is the metadata folder.
	idRE      = regexp.MustCompile(`^[A-Za-z0-9]+([_.-][A-Za-z0-9]+)*$`)
	versionRE = regexp.MustCompile(`^(\d+)(\.\d+)?(\.\d+)?(\.\d+)?(-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?(\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$`)
)

func validID(id string) bool { return len(id) <= 100 && idRE.MatchString(id) }

// normalizeVersion writes a version as NuGet does: at least three parts, a fourth only if not zero, no leading
// zeros, no build metadata (1.0 is 1.0.0, 1.0.0.0 is 1.0.0, 01.2.3+abc is 1.2.3). ok is false if v is not a
// NuGet version.
func normalizeVersion(v string) (string, bool) {
	m := versionRE.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil || len(v) > 128 {
		return "", false
	}
	var parts []string
	for i := 1; i <= 4; i++ {
		d := strings.TrimPrefix(m[i], ".")
		if d == "" {
			d = "0"
		}
		n, err := strconv.ParseUint(d, 10, 31)
		if err != nil {
			return "", false
		}
		if i == 4 && n == 0 {
			continue
		}
		parts = append(parts, strconv.FormatUint(n, 10))
	}
	return strings.Join(parts, ".") + m[5], true
}

// compareVersions orders normalized versions as NuGet does: numeric parts, then a release after its prereleases,
// then prerelease labels part by part (numeric parts numerically and before others, others case-insensitively).
func compareVersions(a, b string) int {
	ar, ap, _ := strings.Cut(a, "-")
	br, bp, _ := strings.Cut(b, "-")
	as, bs := strings.Split(ar, "."), strings.Split(br, ".")
	for len(as) < 4 {
		as = append(as, "0")
	}
	for len(bs) < 4 {
		bs = append(bs, "0")
	}
	for i := range 4 {
		x, _ := strconv.Atoi(as[i])
		y, _ := strconv.Atoi(bs[i])
		if x != y {
			if x < y {
				return -1
			}
			return 1
		}
	}
	switch {
	case ap == "" && bp == "":
		return 0
	case ap == "":
		return 1
	case bp == "":
		return -1
	}
	al, bl := strings.Split(ap, "."), strings.Split(bp, ".")
	for i := 0; i < len(al) && i < len(bl); i++ {
		x, xerr := strconv.Atoi(al[i])
		y, yerr := strconv.Atoi(bl[i])
		switch {
		case xerr == nil && yerr == nil:
			if x != y {
				if x < y {
					return -1
				}
				return 1
			}
		case xerr == nil:
			return -1
		case yerr == nil:
			return 1
		default:
			if c := strings.Compare(strings.ToLower(al[i]), strings.ToLower(bl[i])); c != 0 {
				return c
			}
		}
	}
	return len(al) - len(bl)
}

func prerelease(v string) bool { return strings.Contains(v, "-") }

// purlOf is the package URL of a package version.
func purlOf(id, version string) string {
	return packageurl.NewPackageURL("nuget", "", id, version, nil, "").ToString()
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show packages, not cached documents.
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
	// NuGet clients send the API key in its own header when pushing and deleting.
	if key := r.Header.Get("X-NuGet-ApiKey"); key != "" && r.Header.Get("Authorization") == "" {
		r.Header.Set("Authorization", "Bearer "+key)
	}
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	segs := strings.Split(rest, "/")
	switch {
	case rest == "v3/index.json" && get:
		h.serviceIndex(w, r, rp)
	case (rest == "api/v2/package" || rest == "api/v2/package/") && (r.Method == http.MethodPut || r.Method == http.MethodPost):
		// dotnet nuget push adds the trailing slash.
		h.push(w, r, rp)
	case len(segs) == 5 && segs[0] == "api" && segs[1] == "v2" && segs[2] == "package" && r.Method == http.MethodDelete:
		h.delete(w, r, rp, segs[3], segs[4])
	case len(segs) == 3 && segs[0] == "v3-flatcontainer" && segs[2] == "index.json" && get:
		h.versionsIndex(w, r, rp, segs[1])
	case len(segs) == 4 && segs[0] == "v3-flatcontainer" && get:
		h.file(w, r, rp, segs[1], segs[2], segs[3])
	case len(segs) == 4 && segs[0] == "v3" && segs[1] == "registration" && segs[3] == "index.json" && get:
		h.registration(w, r, rp, segs[2])
	case rest == "v3/search" && get:
		h.search(w, r, rp)
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// pkgRef is a lower-case package ID and normalized lower-case version from a URL. ok is false if either is
// invalid or not in lower case.
func pkgRef(id, version string) (string, string, bool) {
	v, ok := normalizeVersion(version)
	if !ok || !validID(id) || id != strings.ToLower(id) || strings.ToLower(v) != version {
		return "", "", false
	}
	return id, version, true
}

// authorize checks the caller's permission on a package's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, id string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, strings.ToLower(id)+"/", action)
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

// members returns the NuGet members of a virtual repository the caller may read the package in (any package if
// id is empty: the caller may read the member's root).
func (h *handler) members(r *http.Request, rp *repo.Repository, id string, depth int) ([]*repo.Repository, error) {
	if depth >= maxVirtualDepth {
		return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if id != "" && h.authorize(r, m, id, auth.Read) != nil {
			continue
		}
		if id == "" && h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
			continue
		}
		out = append(out, m)
	}
	return out, nil
}

// allMembers returns the NuGet members of a virtual repository, without regard to the caller's permissions.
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
// version of the package. It looks at every member, whatever the caller may read: remote versions of a package
// hosted locally must stay hidden from callers who cannot see the local ones too (dependency confusion).
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, id string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, m.ID, id+"/", 2, "", 1)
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
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, m), id, depth+1); ok || err != nil {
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
