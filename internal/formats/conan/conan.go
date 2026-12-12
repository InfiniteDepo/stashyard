// SPDX-License-Identifier: Apache-2.0

// Package conan serves Conan 2 repositories (the Conan v2 REST API with revisions). With <ref> being
// <name>/<version>/<user>/<channel> ("_" for no user or channel):
//
//	GET    /conan/<repo>/v1/ping                                                capabilities (revisions)
//	GET    /conan/<repo>/v2/users/authenticate                                  basic auth with an API key: the key as a token
//	GET    /conan/<repo>/v2/users/check_credentials
//	GET    /conan/<repo>/v2/conans/search?q=<pattern>                           recipe references
//	GET    /conan/<repo>/v2/conans/<ref>/latest                                 the latest recipe revision
//	GET    /conan/<repo>/v2/conans/<ref>/revisions                              recipe revisions, newest first
//	DELETE /conan/<repo>/v2/conans/<ref>[/revisions/<rrev>]                     every revision, or one
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/files                 a recipe revision's files
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/files/<file>          (PUT uploads)
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/search                the revision's packages and their settings
//	DELETE /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages[/<pkgid>]    every package, or every revision of one
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages/<pkgid>/latest
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages/<pkgid>/revisions
//	DELETE /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages/<pkgid>/revisions/<prev>
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages/<pkgid>/revisions/<prev>/files
//	GET    /conan/<repo>/v2/conans/<ref>/revisions/<rrev>/packages/<pkgid>/revisions/<prev>/files/<file>  (PUT uploads)
//
// Files are stored at <ref>/<rrev>/export/<file> and <ref>/<rrev>/package/<pkgid>/<prev>/<file>. A revision exists
// once its conanmanifest.txt does (Conan uploads it last); its time is when that manifest was stored.
package conan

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
const Name = "conan"

// dirMeta holds a remote's cached API documents.
const dirMeta = "_conan"

// manifest is the file whose presence completes a revision.
const manifest = "conanmanifest.txt"

const maxVirtualDepth = 5

var (
	// partRE is a reference's name, version, user or channel (Conan's rule); "_" stands for no user or channel.
	partRE = regexp.MustCompile(`^(?:_|[A-Za-z0-9_][A-Za-z0-9_+.-]{0,100})$`)
	// nameRE is a recipe name: lowercase, as Conan 2 requires, and never starting with "_" (the metadata folder).
	nameRE = regexp.MustCompile(`^[a-z0-9][a-z0-9_+.-]{0,100}$`)
	// revRE is a recipe or package revision, or a package ID (hashes; a revision from scm mode is a commit).
	revRE  = regexp.MustCompile(`^[0-9A-Za-z]{1,64}$`)
	fileRE = regexp.MustCompile(`^[A-Za-z0-9_][A-Za-z0-9_.+-]{0,127}$`)
)

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show recipes and packages, not cached API documents.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// A remote's cached API documents are not packages: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
}

type handler struct {
	svc *format.Services
}

// ref is a recipe reference without its revision.
type ref struct{ name, version, user, channel string }

func (f ref) path() string { return f.name + "/" + f.version + "/" + f.user + "/" + f.channel }

// String is the reference as the API writes it: name/version@user/channel.
func (f ref) String() string { return f.name + "/" + f.version + "@" + f.user + "/" + f.channel }

// scope is a recipe revision (pkgid empty) or a package revision: a directory of files.
type scope struct {
	ref               ref
	rrev, pkgid, prev string
}

// dir is where the scope's files are stored.
func (s scope) dir() string {
	if s.pkgid == "" {
		return s.ref.path() + "/" + s.rrev + "/export/"
	}
	return s.ref.path() + "/" + s.rrev + "/package/" + s.pkgid + "/" + s.prev + "/"
}

// revision is the scope's own revision: the recipe revision, or the package revision.
func (s scope) revision() string {
	if s.pkgid == "" {
		return s.rrev
	}
	return s.prev
}

// api is the scope's API path, below v2/conans/.
func (s scope) api() string {
	if s.pkgid == "" {
		return s.ref.path() + "/revisions/" + s.rrev
	}
	return s.ref.path() + "/revisions/" + s.rrev + "/packages/" + s.pkgid + "/revisions/" + s.prev
}

// purl is the package URL of the scope's files.
func (s scope) purl() string {
	q := []string{}
	if s.ref.user != "_" {
		q = append(q, "user="+s.ref.user)
	}
	if s.ref.channel != "_" {
		q = append(q, "channel="+s.ref.channel)
	}
	q = append(q, "rrev="+s.rrev)
	if s.prev != "" {
		q = append(q, "prev="+s.prev)
	}
	return "pkg:conan/" + s.ref.name + "@" + s.ref.version + "?" + strings.Join(q, "&")
}

// revs is a list of revisions: a recipe's (pkgid empty) or a package's within a recipe revision.
type revs struct {
	ref         ref
	rrev, pkgid string
}

// prefix is the directory the revisions are stored in, and tail what follows a revision to its manifest.
func (v revs) prefix() (prefix, tail string) {
	if v.pkgid == "" {
		return v.ref.path() + "/", "/export/" + manifest
	}
	return v.ref.path() + "/" + v.rrev + "/package/" + v.pkgid + "/", "/" + manifest
}

// api is the revision list's API path, below v2/conans/.
func (v revs) api() string {
	if v.pkgid == "" {
		return v.ref.path() + "/revisions"
	}
	return v.ref.path() + "/revisions/" + v.rrev + "/packages/" + v.pkgid + "/revisions"
}

// at is the scope of one of the revisions.
func (v revs) at(rev string) scope {
	if v.pkgid == "" {
		return scope{ref: v.ref, rrev: rev}
	}
	return scope{ref: v.ref, rrev: v.rrev, pkgid: v.pkgid, prev: rev}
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
	del := r.Method == http.MethodDelete
	switch {
	case rest == "v1/ping" && get:
		w.Header().Set("X-Conan-Server-Capabilities", "revisions")
		w.WriteHeader(http.StatusOK)
		return
	case rest == "v2/users/authenticate" && get:
		h.authenticate(w, r, rp)
		return
	case rest == "v2/users/check_credentials" && get:
		h.checkCredentials(w, r, rp)
		return
	case rest == "v2/conans/search" && get:
		h.search(w, r, rp)
		return
	}
	segs, ok := strings.CutPrefix(rest, "v2/conans/")
	if !ok {
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
		return
	}
	s := strings.Split(segs, "/")
	if len(s) < 4 || !nameRE.MatchString(s[0]) || !partRE.MatchString(s[1]) || !partRE.MatchString(s[2]) || !partRE.MatchString(s[3]) ||
		s[1] == "_" {
		h.fail(w, fmt.Errorf("%w: invalid reference", httpx.ErrNotFound))
		return
	}
	f := ref{name: s[0], version: s[1], user: s[2], channel: s[3]}
	s = s[4:]
	for i, x := range s {
		// Revisions and package IDs sit after their keyword; file names after "files".
		switch {
		case i > 0 && (s[i-1] == "revisions" || s[i-1] == "packages") && !revRE.MatchString(x):
			h.fail(w, fmt.Errorf("%w: invalid revision or package ID", httpx.ErrNotFound))
			return
		case i > 0 && s[i-1] == "files" && !fileRE.MatchString(x):
			h.fail(w, fmt.Errorf("%w: invalid file name", httpx.ErrNotFound))
			return
		}
	}
	recipe := revs{ref: f}
	switch {
	case len(s) == 0 && del:
		h.deleteTree(w, r, rp, f.path()+"/")
	case len(s) == 1 && s[0] == "latest" && get:
		h.latest(w, r, rp, recipe)
	case len(s) == 1 && s[0] == "revisions" && get:
		h.revisions(w, r, rp, recipe)
	case len(s) == 2 && s[0] == "revisions" && del:
		h.deleteTree(w, r, rp, f.path()+"/"+s[1]+"/")
	case len(s) == 3 && s[0] == "revisions" && s[2] == "files" && get:
		h.files(w, r, rp, scope{ref: f, rrev: s[1]})
	case len(s) == 4 && s[0] == "revisions" && s[2] == "files" && get:
		h.download(w, r, rp, scope{ref: f, rrev: s[1]}, s[3])
	case len(s) == 4 && s[0] == "revisions" && s[2] == "files" && r.Method == http.MethodPut:
		h.upload(w, r, rp, scope{ref: f, rrev: s[1]}, s[3])
	case len(s) == 3 && s[0] == "revisions" && s[2] == "search" && get:
		h.packageSearch(w, r, rp, scope{ref: f, rrev: s[1]})
	case len(s) == 3 && s[0] == "revisions" && s[2] == "packages" && del:
		h.deleteTree(w, r, rp, f.path()+"/"+s[1]+"/package/")
	case len(s) == 4 && s[0] == "revisions" && s[2] == "packages" && del:
		h.deleteTree(w, r, rp, f.path()+"/"+s[1]+"/package/"+s[3]+"/")
	case len(s) == 5 && s[0] == "revisions" && s[2] == "packages" && s[4] == "latest" && get:
		h.latest(w, r, rp, revs{ref: f, rrev: s[1], pkgid: s[3]})
	case len(s) == 5 && s[0] == "revisions" && s[2] == "packages" && s[4] == "revisions" && get:
		h.revisions(w, r, rp, revs{ref: f, rrev: s[1], pkgid: s[3]})
	case len(s) == 6 && s[0] == "revisions" && s[2] == "packages" && s[4] == "revisions" && del:
		h.deleteTree(w, r, rp, scope{ref: f, rrev: s[1], pkgid: s[3], prev: s[5]}.dir())
	case len(s) == 7 && s[0] == "revisions" && s[2] == "packages" && s[4] == "revisions" && s[6] == "files" && get:
		h.files(w, r, rp, scope{ref: f, rrev: s[1], pkgid: s[3], prev: s[5]})
	case len(s) == 8 && s[0] == "revisions" && s[2] == "packages" && s[4] == "revisions" && s[6] == "files" && get:
		h.download(w, r, rp, scope{ref: f, rrev: s[1], pkgid: s[3], prev: s[5]}, s[7])
	case len(s) == 8 && s[0] == "revisions" && s[2] == "packages" && s[4] == "revisions" && s[6] == "files" && r.Method == http.MethodPut:
		h.upload(w, r, rp, scope{ref: f, rrev: s[1], pkgid: s[3], prev: s[5]}, s[7])
	default:
		h.fail(w, fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path))
	}
}

// authenticate answers Conan's login: basic auth with an API key (or the bootstrap token) returns that key, which
// Conan then sends as a bearer token. A password is refused: the server issues no tokens of its own for it.
func (h *handler) authenticate(w http.ResponseWriter, r *http.Request, _ *repo.Repository) {
	_, secret, ok := r.BasicAuth()
	if !ok || secret == "" {
		h.fail(w, fmt.Errorf("%w: log in with your user name and an API key", auth.ErrUnauthenticated))
		return
	}
	type principals interface {
		Principal(r *http.Request) (*auth.Principal, error)
	}
	ps, ok := h.svc.Auth.(principals)
	if !ok {
		h.fail(w, errors.New("authentication is not available"))
		return
	}
	p, err := ps.Principal(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	switch p.Method {
	case auth.MethodToken, auth.MethodBootstrap:
	case auth.MethodPassword, auth.MethodLDAP:
		h.fail(w, fmt.Errorf("%w: log in with an API key in place of your password", auth.ErrUnauthenticated))
		return
	default:
		h.fail(w, fmt.Errorf("%w: log in with your user name and an API key", auth.ErrUnauthenticated))
		return
	}
	// What the key may read is decided on each request it is sent with.
	plainText(w)
	_, _ = w.Write([]byte(secret)) //nolint:gosec // G705: plain text, never sniffed (plainText).
}

// checkCredentials answers 200 to a logged-in caller.
func (h *handler) checkCredentials(w http.ResponseWriter, r *http.Request, _ *repo.Repository) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: not logged in", auth.ErrUnauthenticated))
		return
	}
	plainText(w)
	_, _ = w.Write([]byte(h.svc.Auth.Actor(r))) //nolint:gosec // G705: plain text, never sniffed (plainText).
}

// plainText marks a reply as plain text that browsers must not sniff or run.
func plainText(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "sandbox")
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

// allMembers returns the conan members of a virtual repository, without regard to the caller's permissions.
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
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
