// SPDX-License-Identifier: Apache-2.0

// Package cocoapods serves CocoaPods spec repositories (the CDN protocol CocoaPods 1.7.2 and later read) and
// the pods' source archives:
//
//	GET    /cocoapods/<repo>/CocoaPods-version.yml                         marks the URL as a CDN source
//	GET    /cocoapods/<repo>/all_pods_versions_<a>_<b>_<c>.txt              the versions of the pods in a shard
//	GET    /cocoapods/<repo>/Specs/<a>/<b>/<c>/<Name>/<v>/<Name>.podspec.json  a version's podspec
//	GET    /cocoapods/<repo>/all_pods.txt                                   every pod name
//	GET    /cocoapods/<repo>/deprecated_podspecs.txt                        deprecated podspecs (a remote's)
//	GET    /cocoapods/<repo>/pods/<Name>/<v>/<file>                         a version's source archive
//	PUT    /cocoapods/<repo>/pods/<Name>/<v>/<file>                         upload a .tar.gz, .tgz or .zip with <Name>.podspec.json
//	DELETE /cocoapods/<repo>/pods/<Name>/<v>/<file>
//
// A shard is named by the first three hex digits of the MD5 of the pod's name. Served podspecs point their source
// at the server: an uploaded pod at its archive (with its SHA-256), a remote's pod whose source is a GitHub
// repository at a tag or commit at GitHub's tarball of it, cached by the server.
package cocoapods

import (
	"context"
	"crypto/md5" //nolint:gosec // CocoaPods names shards by the MD5 of a pod's name; not a security use.
	"encoding/hex"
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
const Name = "cocoapods"

// dirMeta holds a remote's cached spec repository files.
const dirMeta = "_cocoapods"

const maxVirtualDepth = 5

var (
	// nameRE is a pod name; never starting with "_" or "." (the metadata folder, hidden files).
	nameRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+.-]{0,127}$`)
	// versionRE is a pod version (CocoaPods' rule: numbers, then an optional pre-release).
	versionRE = regexp.MustCompile(`^[0-9]+(?:\.[0-9A-Za-z]+)*(?:-[0-9A-Za-z.-]+)?$`)
	fileRE    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_+.-]{0,200}\.(?:tar\.gz|tgz|zip)$`)
	shardRE   = regexp.MustCompile(`^all_pods_versions_([0-9a-f])_([0-9a-f])_([0-9a-f])\.txt$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show pods, not cached spec repository files.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached spec repository files are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
}

// shard returns the shard of a pod name: the first three hex digits of its name's MD5.
func shard(name string) string {
	sum := md5.Sum([]byte(name)) //nolint:gosec // see the import
	return hex.EncodeToString(sum[:])[:3]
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
	case rest == "CocoaPods-version.yml" && get:
		h.versionFile(w, r, rp)
		return
	case shardRE.MatchString(rest) && get:
		m := shardRE.FindStringSubmatch(rest)
		h.shardFile(w, r, rp, m[1]+m[2]+m[3])
		return
	case rest == "all_pods.txt" && get:
		h.allPods(w, r, rp)
		return
	case rest == "deprecated_podspecs.txt" && get:
		h.deprecated(w, r, rp)
		return
	case len(segs) == 7 && segs[0] == "Specs" && get:
		name, version := segs[4], segs[5]
		if !nameRE.MatchString(name) || !versionRE.MatchString(version) || segs[6] != name+".podspec.json" ||
			segs[1]+segs[2]+segs[3] != shard(name) {
			break
		}
		h.podspec(w, r, rp, name, version)
		return
	case len(segs) == 4 && segs[0] == "pods":
		name, version, file := segs[1], segs[2], segs[3]
		if !nameRE.MatchString(name) || !versionRE.MatchString(version) || !fileRE.MatchString(file) {
			break
		}
		switch {
		case get:
			h.download(w, r, rp, name, version, file)
		case r.Method == http.MethodPut:
			h.upload(w, r, rp, name, version, file)
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, name+"/"+version+"/"+file)
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
		return
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		return
	}
	h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// readable reports whether the caller may read p in every repository of chain.
func (h *handler) readable(r *http.Request, chain []*repo.Repository, p string) bool {
	for _, x := range chain {
		if !h.readsEverything(r, x) && h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
			return false
		}
	}
	return true
}

func (h *handler) authorizeRead(w http.ResponseWriter, r *http.Request, rp *repo.Repository) bool {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return false
	}
	return true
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

// allMembers returns the cocoapods members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "specRepository"
		}
	}
	return out, nil
}
