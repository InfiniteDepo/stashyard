// SPDX-License-Identifier: Apache-2.0

// Package huggingface serves Hugging Face model and dataset repositories through the Hub's HTTP API, as
// huggingface_hub (the hf CLI, transformers, datasets) uses it with HF_ENDPOINT set to /huggingface/<repo>:
//
//	GET    /api/whoami-v2                                       the caller (hf auth login, hf auth whoami)
//	POST   /api/repos/create, DELETE /api/repos/delete          create or delete a repository (local)
//	GET    /api/{models,datasets}/<id>[/revision/<rev>]         a repository's information and files at a revision
//	GET    /api/{models,datasets}/<id>/tree/<rev>[/<path>]      its files and folders
//	POST   /api/{models,datasets}/<id>/preupload/<rev>          how each file of a commit is sent (local)
//	POST   /api/{models,datasets}/<id>/commit/<rev>             a commit (local)
//	POST   /[datasets/]<id>.git/info/lfs/objects/batch          where large files are uploaded (Git LFS batch API)
//	PUT    /api/lfs/{models,datasets}/<id>/<sha256>             a large file's upload
//	GET    /[datasets/]<id>/resolve/<rev>/<path>                a file
//
// <id> is <namespace>/<name>, or a name alone (as the Hub's oldest models are). Local repositories have one branch,
// main, and keep every commit.
package huggingface

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/cleanup"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// Name is the format identifier.
const Name = "huggingface"

// dirMeta holds commits, branches and a remote's cached repository information.
const dirMeta = "_huggingface"

// maxVirtualDepth bounds nesting of virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// mainBranch is the branch local repositories have.
const mainBranch = "main"

var (
	// segRE is a segment of a repository ID.
	segRE = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,95}$`)
	// commitRE is a commit ID.
	commitRE = regexp.MustCompile(`^[0-9a-f]{40}$`)
	// oidRE is a SHA-256, a large file's ID.
	oidRE = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// kinds are the repository types served, by their URL and storage folder.
var kinds = map[string]string{"models": "model", "datasets": "dataset"}

// hfRepo names a repository: its kind ("models" or "datasets") and ID.
type hfRepo struct {
	kind, id string
}

// newRepo names a repository. IDs are case-insensitive, as on the Hub (which redirects OPENAI-COMMUNITY/GPT2 to
// openai-community/gpt2): they are kept in lower case, so storage, remote.include and remote.exclude, and a local
// member's precedence over remotes see one repository whatever the case it is asked for in.
func newRepo(kind, id string) hfRepo { return hfRepo{kind: kind, id: strings.ToLower(id)} }

// prefix is the folder of the repository's files: <kind>/<id>/.
func (x hfRepo) prefix() string { return x.kind + "/" + x.id + "/" }

// meta is the folder of the repository's commits and branches.
func (x hfRepo) meta() string { return dirMeta + "/" + x.prefix() }

// urlPrefix is how the Hub's URLs name the repository: datasets/<id> or <id>.
func (x hfRepo) urlPrefix() string {
	if x.kind == "datasets" {
		return "datasets/" + x.id
	}
	return x.id
}

func (x hfRepo) filePath(commit, file string) string { return x.prefix() + commit + "/" + file }

func validID(segs []string) bool {
	if len(segs) < 1 || len(segs) > 2 {
		return false
	}
	for _, s := range segs {
		if !segRE.MatchString(s) || strings.Contains(s, "..") || strings.HasSuffix(s, ".git") {
			return false
		}
	}
	return true
}

func parseID(id string) bool { return validID(strings.Split(id, "/")) }

// validFile reports whether p is a usable file path in a repository.
func validFile(p string) bool {
	if p == "" || len(p) > 1024 || strings.HasPrefix(p, "/") || strings.HasSuffix(p, "/") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == "" || s == "." || s == ".." || s == ".git" || strings.ContainsAny(s, "\x00\\") {
			return false
		}
	}
	return true
}

// purlOf is a file's package URL. A dataset's says so (repository_type=dataset), so that a model and a dataset with
// the same ID are different packages, whose commits cleanup counts apart.
func purlOf(x hfRepo, commit string) string {
	p := "pkg:huggingface/" + x.id + "@" + commit
	if x.kind == "datasets" {
		p += "?repository_type=dataset"
	}
	return p
}

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// HiddenFolders implements format.Lister: listings show files, not commits and cached information.
func (Format) HiddenFolders() []string { return []string{dirMeta} }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler { return &handler{svc: svc} }

func init() {
	// Commits, branches and a remote's cached information are not files: cleanup rules never delete them.
	cleanup.RegisterProtector(Name, protectMetadata)
	// Cleanup keeps versions per repository type: a dataset and a model with the same ID are different
	// repositories.
	cleanup.RegisterScope("huggingface", cleanup.QualifierScope("repository_type"))
}

type handler struct {
	svc *format.Services
}

// splitID finds the repository ID at the start of segs, ended by one of the keywords (at index 1 or 2): the ID and
// the segments from the keyword on. Without a keyword, all of segs is the ID.
func splitID(segs []string, keywords ...string) ([]string, []string, bool) {
	for _, k := range []int{2, 1} {
		if len(segs) > k && validID(segs[:k]) {
			for _, kw := range keywords {
				if segs[k] == kw {
					return segs[:k], segs[k:], true
				}
			}
		}
	}
	if validID(segs) {
		return segs, nil, true
	}
	return nil, nil, false
}

func (h *handler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	// Segments are unescaped one by one: a revision such as refs/pr/1 comes escaped as one segment.
	raw := strings.Split(strings.TrimPrefix(r.URL.EscapedPath(), "/"), "/")
	segs := make([]string, len(raw))
	for i, s := range raw {
		u, err := url.PathUnescape(s)
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
			return
		}
		segs[i] = u
	}
	rp, err := h.svc.Repos.Get(r.Context(), segs[0])
	if err == nil && rp.Format != Name {
		err = fmt.Errorf("%w: %s", repo.ErrNotFound, segs[0])
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	segs = segs[1:]
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	notFound := fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path)
	switch {
	case len(segs) == 2 && segs[0] == "api" && segs[1] == "whoami-v2" && get:
		h.whoami(w, r, rp)
	case len(segs) == 3 && segs[0] == "api" && segs[1] == "repos" && segs[2] == "create" && r.Method == http.MethodPost:
		h.createRepo(w, r, rp)
	case len(segs) == 3 && segs[0] == "api" && segs[1] == "repos" && segs[2] == "delete" && r.Method == http.MethodDelete:
		h.deleteRepo(w, r, rp)
	case len(segs) >= 4 && segs[0] == "api" && segs[1] == "lfs" && kinds[segs[2]] != "" && r.Method == http.MethodPut:
		id, oid := segs[3:len(segs)-1], segs[len(segs)-1]
		if !validID(id) || !oidRE.MatchString(oid) {
			h.fail(w, notFound)
			return
		}
		h.lfsPut(w, r, rp, newRepo(segs[2], strings.Join(id, "/")), oid)
	case len(segs) >= 3 && segs[0] == "api" && kinds[segs[1]] != "":
		h.api(w, r, rp, segs[1], segs[2:])
	default:
		kind := "models"
		if len(segs) > 0 && segs[0] == "datasets" {
			kind, segs = "datasets", segs[1:]
		}
		// <id>.git/info/lfs/objects/batch
		if n := len(segs); n >= 5 && strings.Join(segs[n-4:], "/") == "info/lfs/objects/batch" && r.Method == http.MethodPost {
			id := append([]string(nil), segs[:n-4]...)
			last, ok := strings.CutSuffix(id[len(id)-1], ".git")
			id[len(id)-1] = last
			if !ok || !validID(id) {
				h.fail(w, notFound)
				return
			}
			h.lfsBatch(w, r, rp, newRepo(kind, strings.Join(id, "/")))
			return
		}
		id, rest, ok := splitID(segs, "resolve")
		if !ok || len(rest) < 3 || !get {
			h.fail(w, notFound)
			return
		}
		file := strings.Join(rest[2:], "/")
		if !validFile(file) {
			h.fail(w, notFound)
			return
		}
		h.resolveFile(w, r, rp, newRepo(kind, strings.Join(id, "/")), rest[1], file)
	}
}

// api routes /api/{models,datasets}/<id>[/<action>/<rev>[/<path>]].
func (h *handler) api(w http.ResponseWriter, r *http.Request, rp *repo.Repository, kind string, segs []string) {
	get := r.Method == http.MethodGet || r.Method == http.MethodHead
	notFound := fmt.Errorf("%w: %s %s", httpx.ErrNotFound, r.Method, r.URL.Path)
	id, rest, ok := splitID(segs, "revision", "tree", "preupload", "commit")
	if !ok {
		h.fail(w, notFound)
		return
	}
	x := newRepo(kind, strings.Join(id, "/"))
	switch {
	case len(rest) == 0 && get:
		h.info(w, r, rp, x, mainBranch)
	case len(rest) == 2 && rest[0] == "revision" && get:
		h.info(w, r, rp, x, rest[1])
	case len(rest) >= 2 && rest[0] == "tree" && get:
		h.tree(w, r, rp, x, rest[1], strings.Join(rest[2:], "/"))
	case len(rest) == 2 && rest[0] == "preupload" && r.Method == http.MethodPost:
		h.preupload(w, r, rp, x, rest[1])
	case len(rest) == 2 && rest[0] == "commit" && r.Method == http.MethodPost:
		h.commit(w, r, rp, x, rest[1])
	default:
		h.fail(w, notFound)
	}
}

// hubError is an error the Hub's clients recognize: X-Error-Code tells a missing repository, revision and file apart.
type hubError struct {
	code string
	err  error
}

func (e *hubError) Error() string { return e.err.Error() }
func (e *hubError) Unwrap() error { return e.err }

func repoNotFound(x hfRepo) error {
	return &hubError{"RepoNotFound", fmt.Errorf("%w: repository %s not found", artifact.ErrNotFound, x.id)}
}

func revisionNotFound(x hfRepo, rev string) error {
	return &hubError{"RevisionNotFound", fmt.Errorf("%w: revision %s not found in %s", artifact.ErrNotFound, rev, x.id)}
}

func entryNotFound(x hfRepo, file string) error {
	return &hubError{"EntryNotFound", fmt.Errorf("%w: %s not found in %s", artifact.ErrNotFound, file, x.id)}
}

// fail answers with the status httpx gives err, as the Hub does: {"error": ...} with X-Error-Code and
// X-Error-Message headers.
func (h *handler) fail(w http.ResponseWriter, err error) {
	if errors.Is(err, remote.ErrNotFound) {
		err = fmt.Errorf("%w: %w", httpx.ErrNotFound, err)
	}
	status := httpx.Status(err)
	if errors.Is(err, errPrecondition) {
		status = http.StatusPreconditionFailed
	}
	msg := err.Error()
	if status == http.StatusInternalServerError {
		h.svc.Log.Error("request failed", "err", err)
		msg = "internal error"
	}
	var he *hubError
	if errors.As(err, &he) {
		w.Header().Set("X-Error-Code", he.code)
	}
	w.Header().Set("X-Error-Message", strings.ToValidUTF8(strings.ReplaceAll(msg, "\n", " "), ""))
	if status == http.StatusUnauthorized {
		w.Header().Set("WWW-Authenticate", `Bearer realm="huggingface"`)
	}
	writeJSON(w, status, map[string]string{"error": msg})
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

// allMembers returns the huggingface members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// protectMetadata keeps commits, branches and cached information whatever the cleanup rules say. Large files
// uploaded for a commit that never came are not kept.
func protectMetadata(_ context.Context, _ db.Conn, _ *repo.Repository, items []cleanup.Item) (map[int64]string, error) {
	out := map[int64]string{}
	for _, it := range items {
		if strings.HasPrefix(it.Path, dirMeta+"/") && !strings.Contains(it.Path, "/uploads/") {
			out[it.ID] = "registryMetadata"
		}
	}
	return out, nil
}
