// SPDX-License-Identifier: Apache-2.0

// Package docker is the Docker and OCI image format: the OCI Distribution API v1.1 at /v2/, with local, remote
// (pull-through cache of Docker Hub, MCR, ghcr.io and other registries) and virtual repositories.
//
// A client names images as <host>/<repository>/<image>, so the first segment of a registry name is the
// Stashyard repository and the rest is the image:
//
//	docker pull registry.example.org/containers/team/app:1.2
//	  -> repository "containers", image "team/app", tag "1.2"
//
// Inside the repository an image keeps its content in reserved folders (image name components cannot start with
// "_", so these never collide with image names):
//
//	<image>/_manifests/<digest>  manifests and indexes, with their media type and references in the metadata
//	<image>/_tags/<tag>          the tagged manifest's bytes (the same blob as its _manifests entry)
//	<image>/_blobs/<digest>      layers and configs
//
// Every one of these is an artifact, so permissions (path patterns match "team/app/**"), browsing, legal holds,
// the trash and blob garbage collection work as for any other format.
package docker

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/quota"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Name is the format identifier.
const Name = "docker"

// Reserved folders of an image.
const (
	dirManifests = "_manifests"
	dirTags      = "_tags"
	dirBlobs     = "_blobs"
)

// maxManifestSize bounds a manifest or index, as registries commonly do.
const maxManifestSize = 4 << 20

// HiddenFolders implements format.Lister: portal listings show images and their tags, not the manifests and
// layers behind them.
func (Format) HiddenFolders() []string { return []string{dirManifests, dirBlobs} }

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

var (
	// imageRE is the distribution spec's repository name grammar, without the leading Stashyard repository.
	componentRE = `[a-z0-9]+(?:(?:\.|_|__|-+)[a-z0-9]+)*`
	imageRE     = regexp.MustCompile(`^` + componentRE + `(?:/` + componentRE + `)*$`)
	tagRE       = regexp.MustCompile(`^[a-zA-Z0-9_][a-zA-Z0-9._-]{0,127}$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// RootPatterns implements format.RootMounter: registry clients only talk to /v2/ at the root.
func (Format) RootPatterns() []string { return []string{"/v2/", "/v2"} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	return &handler{svc: svc, tokens: newTokenCache(), cloud: newCloudCreds()}
}

type handler struct {
	svc    *format.Services
	tokens *tokenCache
	// cloud holds registry credentials obtained from cloud identities (remote.cloudAuth).
	cloud *cloudCreds
	// authWarned holds when a warning about a member rejecting its credentials was last logged, by repository.
	authWarned sync.Map
}

// authWarnEvery limits warnings about an upstream rejecting a repository's credentials.
const authWarnEvery = 10 * time.Minute

// warnAuth logs, at most every authWarnEvery per repository, that a virtual repository skipped a member whose
// upstream rejected its credentials.
func (h *handler) warnAuth(virt, member *repo.Repository, err error) {
	now := time.Now()
	if last, ok := h.authWarned.Load(member.Name); ok && now.Sub(last.(time.Time)) < authWarnEvery {
		return
	}
	h.authWarned.Store(member.Name, now)
	h.svc.Log.Warn("virtual repository skipped a member whose upstream rejected its credentials; check them",
		"repository", virt.Name, "member", member.Name, "err", err)
}

// target is a parsed registry request.
type target struct {
	rp    *repo.Repository
	image string
	// kind is manifests, blobs, uploads, tags or referrers; ref the reference, digest or upload id after it.
	kind, ref string
}

// path joins the image, a reserved folder and a name into an artifact path.
func (t *target) path(dir, name string) string { return t.image + "/" + dir + "/" + name }

// manifestPath is the stored path a manifest reference names, which permissions are checked on: the tag, or the
// manifest itself for a digest.
func (t *target) manifestPath() string { return refPath(t.image, t.ref) }

func refPath(image, ref string) string {
	if validDigest(ref) {
		return image + "/" + dirManifests + "/" + ref
	}
	return image + "/" + dirTags + "/" + ref
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	w.Header().Set("Docker-Distribution-API-Version", "registry/2.0")
	rest, ok := strings.CutPrefix(r.URL.Path, "/v2")
	if !ok {
		h.fail(w, r, errCode{http.StatusNotFound, "NOT_FOUND", "use the registry API at /v2/"})
		return
	}
	rest = strings.TrimPrefix(rest, "/")
	if !h.useToken(r) {
		h.fail(w, r, fmt.Errorf("%w: invalid or expired registry token", auth.ErrUnauthenticated))
		return
	}
	switch {
	case rest == "":
		h.ping(w, r)
		return
	case rest == tokenPath && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.issueToken(w, r)
		return
	}
	name, kind, ref, ok := splitPath(rest)
	if !ok {
		h.fail(w, r, errCode{http.StatusNotFound, "NOT_FOUND", "unknown registry endpoint"})
		return
	}
	t, err := h.parse(r, name, kind, ref)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	switch {
	case kind == "manifests" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.getManifest(w, r, t)
	case kind == "manifests" && r.Method == http.MethodPut:
		h.putManifest(w, r, t)
	case kind == "manifests" && r.Method == http.MethodDelete:
		h.deleteManifest(w, r, t)
	case kind == "blobs" && (r.Method == http.MethodGet || r.Method == http.MethodHead):
		h.getBlob(w, r, t)
	case kind == "blobs" && r.Method == http.MethodDelete:
		h.deleteBlob(w, r, t)
	case kind == "uploads" && t.ref == "" && r.Method == http.MethodPost:
		h.startUpload(w, r, t)
	case kind == "uploads" && t.ref != "" && r.Method == http.MethodPatch:
		h.patchUpload(w, r, t)
	case kind == "uploads" && t.ref != "" && r.Method == http.MethodPut:
		h.finishUpload(w, r, t)
	case kind == "uploads" && t.ref != "" && r.Method == http.MethodGet:
		h.uploadStatus(w, r, t)
	case kind == "uploads" && t.ref != "" && r.Method == http.MethodDelete:
		h.cancelUpload(w, r, t)
	case kind == "tags" && r.Method == http.MethodGet:
		h.listTags(w, r, t)
	case kind == "referrers" && r.Method == http.MethodGet:
		h.referrers(w, r, t)
	default:
		h.fail(w, r, errCode{http.StatusMethodNotAllowed, "UNSUPPORTED", r.Method + " is not supported here"})
	}
}

// ping answers the version check. Clients send it first; a 401 with a challenge tells them to log in.
func (h *handler) ping(w http.ResponseWriter, r *http.Request) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, r, fmt.Errorf("%w: log in with a username and password or API key", auth.ErrUnauthenticated))
		return
	}
	httpx.JSON(w, http.StatusOK, struct{}{})
}

// splitPath splits "<name>/<endpoint>" at the last endpoint marker. Names may contain any of the marker words as
// components, so the last match wins.
func splitPath(p string) (name, kind, ref string, ok bool) {
	type marker struct{ text, kind string }
	best := -1
	for _, m := range []marker{
		{"/manifests/", "manifests"}, {"/blobs/uploads/", "uploads"}, {"/blobs/", "blobs"},
		{"/tags/list", "tags"}, {"/referrers/", "referrers"},
	} {
		i := strings.LastIndex(p, m.text)
		if i <= 0 || i < best {
			continue
		}
		after := p[i+len(m.text):]
		switch m.kind {
		case "tags":
			if after != "" {
				continue
			}
		case "blobs":
			if strings.HasPrefix(after, "uploads/") || after == "uploads" {
				continue // the uploads marker handles it
			}
		}
		if i == best && m.kind == "blobs" {
			continue
		}
		best, name, kind, ref = i, p[:i], m.kind, after
	}
	if best < 0 && strings.HasSuffix(p, "/blobs/uploads") && len(p) > len("/blobs/uploads") {
		return strings.TrimSuffix(p, "/blobs/uploads"), "uploads", "", true
	}
	if best < 0 || (kind != "uploads" && kind != "tags" && ref == "") || strings.Contains(ref, "/") {
		return "", "", "", false
	}
	return name, kind, ref, true
}

// parse resolves the repository and checks the image name and reference syntax.
func (h *handler) parse(r *http.Request, name, kind, ref string) (*target, error) {
	repoName, image, found := strings.Cut(name, "/")
	if !found || !imageRE.MatchString(image) {
		return nil, errCode{http.StatusBadRequest, "NAME_INVALID",
			fmt.Sprintf("%q: name images as <repository>/<image>, such as containers/team/app", name)}
	}
	rp, err := h.svc.Repos.Get(r.Context(), repoName)
	if err != nil || rp.Format != Name {
		return nil, errCode{http.StatusNotFound, "NAME_UNKNOWN", fmt.Sprintf("repository %q is not a docker repository here", repoName)}
	}
	switch kind {
	case "manifests":
		if !tagRE.MatchString(ref) && !validDigest(ref) {
			if r.Method == http.MethodGet || r.Method == http.MethodHead || r.Method == http.MethodDelete {
				// Nothing can be stored under such a reference, so it is simply unknown.
				return nil, errCode{http.StatusNotFound, "MANIFEST_UNKNOWN", fmt.Sprintf("manifest %q not found", ref)}
			}
			return nil, errCode{http.StatusBadRequest, "MANIFEST_INVALID", fmt.Sprintf("%q is not a tag or a sha256 digest", ref)}
		}
	case "blobs", "referrers":
		if !validDigest(ref) {
			if kind == "blobs" && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
				return nil, errCode{http.StatusNotFound, "BLOB_UNKNOWN", fmt.Sprintf("blob %q not found", ref)}
			}
			return nil, errCode{http.StatusBadRequest, "DIGEST_INVALID", fmt.Sprintf("%q is not a sha256 digest", ref)}
		}
	}
	return &target{rp: rp, image: image, kind: kind, ref: ref}, nil
}

// validDigest accepts sha256 digests, the only algorithm the blob store uses.
func validDigest(s string) bool { return blob.ValidDigest(s) }

// authorize checks action on path for the target repository.
func (h *handler) authorize(r *http.Request, rp *repo.Repository, path string, action auth.Action) error {
	return h.svc.Auth.Authorize(r, rp, path, action)
}

// errCode is an OCI error with its HTTP status.
type errCode struct {
	status        int
	code, message string
}

// detailed is a registry error with a detail object, such as the vulnerability findings of a refused pull.
type detailed struct {
	errCode
	detail any
}

func (e errCode) Error() string { return e.message }

type ociError struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	Detail  any    `json:"detail,omitempty"`
}

// writeError writes err as an OCI error body. Codes come from errCode, or from the core errors mapped here.
func writeError(w http.ResponseWriter, svc *format.Services, err error, challenge string) {
	var ec errCode
	var detail any
	var d detailed
	if errors.As(err, &d) {
		ec, detail = d.errCode, d.detail
	} else if !errors.As(err, &ec) {
		status := httpx.Status(err)
		ec = errCode{status: status}
		switch {
		case status == http.StatusServiceUnavailable:
			ec.code = "UNAVAILABLE"
		case status == http.StatusTooManyRequests: // docker and containerd back off on it
			ec.code = "TOOMANYREQUESTS"
		case status == http.StatusUnauthorized:
			ec.code = "UNAUTHORIZED"
		case status == http.StatusForbidden:
			ec.code = "DENIED"
		case errors.Is(err, blob.ErrSessionNotFound):
			ec = errCode{http.StatusNotFound, "BLOB_UPLOAD_UNKNOWN", "upload not found; start it again"}
		case errors.Is(err, blob.ErrBadOffset):
			ec = errCode{status: http.StatusRequestedRangeNotSatisfiable, code: "BLOB_UPLOAD_INVALID"}
		case errors.Is(err, blob.ErrDigestMismatch):
			ec.code = "DIGEST_INVALID"
		case errors.Is(err, blob.ErrSizeMismatch):
			ec.code = "SIZE_INVALID"
		case errors.Is(err, blob.ErrTooLarge):
			ec.code = "SIZE_INVALID"
		case errors.Is(err, quota.ErrExceeded):
			// 413 like every format (no client retries a 4xx), with DENIED so docker and containerd print the
			// message and do not retry.
			ec = errCode{status: http.StatusRequestEntityTooLarge, code: "DENIED"}
		case errors.Is(err, artifact.ErrExists), errors.Is(err, artifact.ErrHeld), errors.Is(err, artifact.ErrInRelease):
			ec = errCode{status: http.StatusConflict, code: "DENIED"}
		case errors.Is(err, remote.ErrAuth), errors.Is(err, remote.ErrUpstream):
			ec.code = "UNAVAILABLE"
		case status == http.StatusNotFound:
			ec.code = "NOT_FOUND"
		case status == http.StatusMethodNotAllowed:
			ec.code = "UNSUPPORTED"
		case status == http.StatusBadRequest:
			ec.code = "UNSUPPORTED"
		default:
			ec = errCode{status: http.StatusInternalServerError, code: "UNKNOWN"}
		}
		if ec.message == "" {
			// The message, like every format's, comes from httpx: it withholds internal and upstream details.
			ec.message = httpx.Message(w, svc.Log, ec.status, err)
		}
	}
	if ec.status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", challenge)
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(ec.status)
	_ = json.NewEncoder(w).Encode(struct {
		Errors []ociError `json:"errors"`
	}{[]ociError{{Code: ec.code, Message: ec.message, Detail: detail}}})
}

// unknown turns a not-found error into the endpoint's OCI code.
func unknown(err error, code, what string) error {
	if isNotFound(err) {
		return errCode{http.StatusNotFound, code, what + " not found"}
	}
	return err
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound) || errors.Is(err, blob.ErrNotFound)
}
