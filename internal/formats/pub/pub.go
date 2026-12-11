// SPDX-License-Identifier: Apache-2.0

// Package pub serves Dart and Flutter package repositories (the hosted Pub repository API, version 2):
//
//	GET    /pub/<repo>/api/packages/<name>                         a package's versions (application/vnd.pub.v2+json)
//	GET    /pub/<repo>/api/packages/<name>/advisories              its security advisories (OSV, versions listed)
//	GET    /pub/<repo>/packages/<name>/versions/<version>.tar.gz   a version's archive
//	DELETE /pub/<repo>/packages/<name>/versions/<version>.tar.gz   delete a version (local)
//	GET    /pub/<repo>/api/packages/versions/new                   dart pub publish: where to upload
//	POST   /pub/<repo>/api/packages/versions/newUpload             the upload (multipart, field "file")
//	GET    /pub/<repo>/api/packages/versions/newUploadFinish       the publish's outcome
//
// The hosted URL a Dart client is given is /pub/<repo>; clients send an API key as a bearer token
// (dart pub token add).
package pub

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
const Name = "pub"

// dirMeta holds a remote's cached package listings.
const dirMeta = "_pub"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// mediaType is the Pub API's response type.
const mediaType = "application/vnd.pub.v2+json"

var (
	// nameRE is a Dart package name: a lowercase identifier, never starting with "_" (the metadata folder).
	nameRE = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
	// versionRE is a semantic version, as pub requires.
	versionRE = regexp.MustCompile(`^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z.-]+)?(\+[0-9A-Za-z.-]+)?$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show archives, not cached listings.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached listings are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
}

func archivePath(name, version string) string { return name + "/" + version + ".tar.gz" }

func purlOf(name, version string) string { return "pkg:pub/" + name + "@" + version }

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
	case rest == "api/packages/versions/new" && get:
		h.uploadURL(w, r, rp)
	case rest == "api/packages/versions/newUpload" && r.Method == http.MethodPost:
		h.upload(w, r, rp)
	case rest == "api/packages/versions/newUploadFinish" && get:
		h.uploadFinish(w, r, rp)
	case len(segs) == 3 && segs[0] == "api" && segs[1] == "packages" && nameRE.MatchString(segs[2]) && get:
		h.listing(w, r, rp, segs[2])
	case len(segs) == 4 && segs[0] == "api" && segs[1] == "packages" && segs[3] == "advisories" && nameRE.MatchString(segs[2]) && get:
		h.advisories(w, r, rp, segs[2])
	case len(segs) == 4 && segs[0] == "packages" && segs[2] == "versions" && strings.HasSuffix(segs[3], ".tar.gz"):
		name, version := segs[1], strings.TrimSuffix(segs[3], ".tar.gz")
		if !nameRE.MatchString(name) || !versionRE.MatchString(version) {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
			return
		}
		switch {
		case get:
			h.download(w, r, rp, name, version)
		case r.Method == http.MethodDelete:
			h.delete(w, r, rp, name, version)
		default:
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrMethod, r.Method))
		}
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

func (h *handler) hostedURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

func (h *handler) readsEverything(r *http.Request, rp *repo.Repository) bool {
	type everywhere interface {
		AuthorizeEverywhere(r *http.Request, rp *repo.Repository, action auth.Action) error
	}
	e, ok := h.svc.Auth.(everywhere)
	return ok && e.AuthorizeEverywhere(r, rp, auth.Read) == nil
}

// pubError is the Pub API's error body, which dart pub shows.
type pubError struct {
	Error struct {
		Code    string `json:"code"`
		Message string `json:"message"`
	} `json:"error"`
}

// fail answers with the status httpx gives err, in the Pub API's error form. A 401 asks for a bearer token, so dart
// pub tells the user to add one.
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
		w.Header().Set("WWW-Authenticate", `Bearer realm="pub", message="add an API key with dart pub token add"`)
	}
	var e pubError
	e.Error.Code, e.Error.Message = strings.ReplaceAll(strings.ToLower(http.StatusText(status)), " ", "_"), msg
	writeJSON(w, status, e)
}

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

// members returns the pub members of a virtual repository the caller may read somewhere in.
func (h *handler) members(r *http.Request, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, m := range h.allMembers(r.Context(), rp) {
		if h.svc.Auth.Authorize(r, m, "", auth.Read) == nil {
			out = append(out, m)
		}
	}
	return out
}

// allMembers returns the pub members of a virtual repository, without regard to the caller's permissions.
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

// protectMetadata keeps a remote's cached listings whatever the cleanup rules say.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
