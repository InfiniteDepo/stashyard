// SPDX-License-Identifier: Apache-2.0

// Package gitlfs serves Git LFS endpoints (the batch API, basic transfers and the locking API), as git lfs uses
// them with lfs.url set to /gitlfs/<repo>:
//
//	POST   /gitlfs/<repo>/objects/batch          where to upload or download objects
//	PUT    /gitlfs/<repo>/objects/<oid>          an object's upload (the URL the batch API gives)
//	GET    /gitlfs/<repo>/objects/<oid>          an object's download (the URL the batch API gives, or with credentials)
//	POST   /gitlfs/<repo>/locks                  lock a file (local)
//	GET    /gitlfs/<repo>/locks                  list locks
//	POST   /gitlfs/<repo>/locks/verify           a push's locks: the caller's and others'
//	POST   /gitlfs/<repo>/locks/<id>/unlock      unlock a file
//
// The same routes are served under /gitlfs/<repo>/info/lfs/, the path git lfs derives from a remote's URL.
package gitlfs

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
const Name = "gitlfs"

// dirMeta holds locks.
const dirMeta = "_gitlfs"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// mediaType is the Git LFS API's type.
const mediaType = "application/vnd.git-lfs+json"

// oidRE is an object ID: a SHA-256.
var oidRE = regexp.MustCompile(`^[0-9a-f]{64}$`)

// objectPath is where an object is stored.
func objectPath(oid string) string { return "objects/" + oid[0:2] + "/" + oid[2:4] + "/" + oid }

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show objects, not locks.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Locks are not objects: cleanup rules never delete them.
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
	rest = strings.TrimPrefix(rest, "info/lfs/")
	segs := strings.Split(rest, "/")
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	switch {
	case rest == "objects/batch" && r.Method == http.MethodPost:
		h.batch(w, r, rp)
	case len(segs) == 2 && segs[0] == "objects" && oidRE.MatchString(segs[1]):
		switch {
		case get:
			h.download(w, r, rp, segs[1])
		case r.Method == http.MethodPut:
			h.upload(w, r, rp, segs[1])
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
	case rest == "locks" && r.Method == http.MethodPost:
		h.createLock(w, r, rp)
	case rest == "locks" && get:
		h.listLocks(w, r, rp)
	case rest == "locks/verify" && r.Method == http.MethodPost:
		h.verifyLocks(w, r, rp)
	case len(segs) == 3 && segs[0] == "locks" && segs[2] == "unlock" && r.Method == http.MethodPost:
		h.unlock(w, r, rp, segs[1])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// endpoint is the repository's LFS URL.
func (h *handler) endpoint(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

// fail answers as the Git LFS API does: {"message": ...}. A 401 asks for basic credentials (LFS-Authenticate), so
// git lfs asks its credential helper.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	if errors.Is(err, errNotImplemented) {
		status = http.StatusNotImplemented
	}
	msg := err.Error()
	if status == http.StatusInternalServerError {
		h.svc.Log.Error("request failed", "err", err)
		msg = "internal error"
	}
	if status == http.StatusUnauthorized {
		w.Header().Set("LFS-Authenticate", `Basic realm="stashyard"`)
		w.Header().Set("WWW-Authenticate", `Basic realm="stashyard"`)
	}
	writeJSON(w, status, map[string]string{"message": msg})
}

// errNotImplemented marks what a repository kind does not offer (locks on a remote): git lfs then skips it.
var errNotImplemented = errors.New("not implemented")

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", mediaType)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) ||
		httpx.Status(err) == http.StatusNotFound
}

// allMembers returns the gitlfs members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// deployTarget resolves where uploads and locks go: the repository itself if local, or a virtual repository's
// default deploy target.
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local gitlfs repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}

// authorizeAll checks an action on rp and on the deploy target, first anywhere and then on p.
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

// protectMetadata keeps locks whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "lfsLock"
		}
	}
	return out, nil
}
