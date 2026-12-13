// SPDX-License-Identifier: Apache-2.0

// Package helm is the classic Helm chart repository format (an index.yaml and chart archives), with local, remote
// (a caching proxy of any chart repository) and virtual repositories. Uploads use the ChartMuseum API, which
// helm cm-push and CI pipelines speak:
//
//	GET    /helm/<repo>/index.yaml                            the repository index
//	GET    /helm/<repo>/charts/<name>/<name>-<version>.tgz     a chart (the URLs the index lists)
//	GET    /helm/<repo>/charts/<name>/<name>-<version>.tgz.prov its provenance file
//	GET    /helm/<repo>/charts/<name>-<version>.tgz[.prov]      the same, by the flat name other tools use
//	POST   /helm/<repo>/api/charts                            upload (the .tgz, or a form with chart and prov)
//	DELETE /helm/<repo>/api/charts/<name>/<version>           delete a version (local)
//
// The repository stores:
//
//	<name>/<name>-<version>.tgz         a chart, with its index entry as metadata
//	<name>/<name>-<version>.tgz.prov    its provenance file
//	_helm/index.yaml                    a remote's cached upstream index
package helm

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"

	"github.com/package-url/packageurl-go"
	"golang.org/x/mod/semver"
	"golang.org/x/sync/singleflight"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Name is the format identifier.
const Name = "helm"

// dirMeta holds a remote's cached upstream index.
const dirMeta = "_helm"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// nameRE accepts chart names. They start with a letter or digit, so no name is the metadata folder.
var nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$`)

func validName(n string) bool { return nameRE.MatchString(n) && !strings.Contains(n, "..") }

// validVersion accepts the semantic versions Helm accepts for charts, with an optional leading v.
func validVersion(v string) bool {
	return len(v) <= 128 && semver.IsValid("v"+strings.TrimPrefix(v, "v")) &&
		strings.Count(strings.TrimPrefix(v, "v"), ".") >= 2 && !strings.ContainsAny(v, "/\\")
}

// compareVersions orders chart versions; versions that are not semantic (from upstreams) sort first, by text.
func compareVersions(a, b string) int {
	va, vb := "v"+strings.TrimPrefix(a, "v"), "v"+strings.TrimPrefix(b, "v")
	switch okA, okB := semver.IsValid(va), semver.IsValid(vb); {
	case okA && okB:
		if c := semver.Compare(va, vb); c != 0 {
			return c
		}
	case okA:
		return 1
	case okB:
		return -1
	}
	return strings.Compare(a, b)
}

func chartFile(name, version string) string { return name + "-" + version + ".tgz" }

func chartPath(name, version string) string { return name + "/" + chartFile(name, version) }

// splitFile splits a chart archive's file name (without .tgz) into the possible name and version pairs: names
// may contain dashes and digits, so <name>-<version> is ambiguous (a-1.0.0-b-2.0.0 is chart a at 1.0.0-b-2.0.0,
// or chart a-1.0.0-b at 2.0.0). Index URLs name the chart's folder too, so only the flat form needs this.
func splitFile(base string) [][2]string {
	var out [][2]string
	for i := range len(base) {
		if base[i] == '-' && validName(base[:i]) && validVersion(base[i+1:]) {
			out = append(out, [2]string{base[:i], base[i+1:]})
		}
	}
	return out
}

// purlOf is a chart version's package URL. The purl specification has no type for Helm charts, so it is generic,
// which cleanup groups versions by and the vulnerability gate leaves alone.
func purlOf(name, version string) string {
	return packageurl.NewPackageURL("generic", "helm", name, version, nil, "").ToString()
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show charts, not the cached index.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, parsed: map[string]*upstreamIndex{}}
}

func init() {
	cleanup.RegisterProtector(Name, protectMetadata)
	cleanup.RegisterPlanner(Name, planCleanup)
	// Chart archives are gzipped tars: the vulnerability gate scans their content.
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".tgz")
}

type handler struct {
	svc *format.Services

	mu      sync.Mutex
	parsed  map[string]*upstreamIndex // parsed upstream indexes, by digest
	seq     int
	parsing singleflight.Group // parses of upstream indexes, by digest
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
	case rest == "index.yaml" && get:
		h.index(w, r, rp)
	case len(segs) == 2 && segs[0] == "charts" && get:
		h.download(w, r, rp, "", segs[1])
	case len(segs) == 3 && segs[0] == "charts" && get:
		h.download(w, r, rp, segs[1], segs[2])
	case rest == "api/charts" && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case len(segs) == 4 && segs[0] == "api" && segs[1] == "charts" && r.Method == http.MethodDelete:
		h.delete(w, r, rp, segs[2], segs[3])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// authorize checks the caller's permission on a chart's folder.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, name string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, name+"/", action)
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// fail writes an error as ChartMuseum does ({"error": "..."}), which is also the server's usual form.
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

// members returns the Helm members of a virtual repository the caller may read the chart in (any chart if name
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

// allMembers returns the Helm members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// localNames adds the names of the charts that local repositories among the members (or nested in virtual
// members) host. It looks at every member, whatever the caller may read: remote versions of a chart hosted
// locally must stay hidden from callers who cannot see the local ones too (dependency confusion).
func (h *handler) localNames(ctx context.Context, members []*repo.Repository, names map[string]bool, depth int) error {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			entries, err := h.svc.Artifacts.Tree(ctx, m.ID, "", 100000)
			if err != nil {
				return err
			}
			for _, e := range entries {
				if e.Folder && validName(e.Name) {
					names[e.Name] = true
				}
			}
		case repo.Virtual:
			if depth >= maxVirtualDepth {
				continue
			}
			if err := h.localNames(ctx, h.allMembers(ctx, m), names, depth+1); err != nil {
				return err
			}
		}
	}
	return nil
}

// protectMetadata keeps the cached index whatever the cleanup rules say: it is not a version.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}

// planCleanup treats a chart and its provenance file as one unit: the version goes with its .tgz, never before it.
var planCleanup = cleanup.UnitPlanner(func(p string) (string, bool, bool) {
	if strings.HasPrefix(p, dirMeta+"/") {
		return "", false, false
	}
	if key, ok := strings.CutSuffix(p, ".tgz.prov"); ok {
		return key, false, true
	}
	if key, ok := strings.CutSuffix(p, ".tgz"); ok {
		return key, true, true
	}
	return "", false, false
})
