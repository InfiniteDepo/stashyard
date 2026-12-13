// SPDX-License-Identifier: Apache-2.0

package huggingface

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // commit IDs are 40 hex digits, as git's
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// maxRequest caps a JSON request body.
	maxRequest = 4 << 20
	// maxCommitLine caps a line of a commit (a small file, base64 in it), and maxCommitFiles its operations.
	maxCommitLine  = 64 << 20
	maxCommitFiles = 100000
	// lfsThreshold is the size from which preupload asks for a file as a large file.
	lfsThreshold = 10 << 20
	// uploadTTL is how long a large file's upload URL is valid.
	uploadTTL = time.Hour
)

// errPrecondition is a commit on a parent that is no longer the branch's head.
var errPrecondition = errors.New("the branch has moved")

// refDoc is a branch: the commit it points at.
type refDoc struct {
	Commit string `json:"commit"`
}

// localSnapshot returns a local repository at a revision: main, or a commit ID.
func (h *handler) localSnapshot(ctx context.Context, rp *repo.Repository, x hfRepo, rev string) (*snapshot, error) {
	var ref refDoc
	err := h.readJSON(ctx, rp, x.meta()+"refs/"+mainBranch, &ref)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, repoNotFound(x)
	}
	if err != nil {
		return nil, err
	}
	commit := ref.Commit
	if rev != mainBranch {
		if !commitRE.MatchString(rev) {
			return nil, revisionNotFound(x, rev)
		}
		commit = rev
	}
	var s snapshot
	err = h.readJSON(ctx, rp, x.meta()+"commits/"+commit+".json", &s)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, revisionNotFound(x, rev)
	}
	if err != nil {
		return nil, err
	}
	s.rp = rp
	return &s, nil
}

// commitID names a commit by what it holds.
func commitID(s *snapshot) string {
	b, _ := json.Marshal(struct {
		Parent, Summary, Author string
		Date                    time.Time
		Files                   []fileEntry
	}{s.Parent, s.Summary, s.Author, s.Date, s.Files})
	sum := sha1.Sum(b) //nolint:gosec // an ID, as git's, not a security check
	return hex.EncodeToString(sum[:])
}

// putJSON stores a small JSON document.
func (h *handler) putJSON(ctx context.Context, rp *repo.Repository, p string, v any) error {
	b, err := json.Marshal(v)
	if err != nil {
		return err
	}
	u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		return err
	}
	defer u.Discard(ctx)
	_, err = h.svc.Artifacts.Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/json", Overwrite: true,
		Internal: true})
	return err
}

// publisher checks that the caller is logged in and may deploy to rp and its deploy target, under prefix (and
// first anywhere, so a refused upload fails before its body is read). It returns the deploy target.
func (h *handler) publisher(r *http.Request, rp *repo.Repository, prefix string) (*repo.Repository, error) {
	if h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		return nil, err
	}
	for _, res := range []string{"", prefix} {
		for _, dst := range []*repo.Repository{rp, target} {
			if err := h.svc.Auth.Authorize(r, dst, res, auth.Deploy); err != nil {
				return nil, err
			}
		}
	}
	return target, nil
}

// repoRequest is the body of /api/repos/create and /api/repos/delete.
type repoRequest struct {
	Name         string  `json:"name"`
	Organization *string `json:"organization"`
	Type         *string `json:"type"`
	Private      *bool   `json:"private"`
}

// target reads which repository a create or delete request names. A name without a namespace is the caller's, as
// on the Hub.
func (q repoRequest) target(actor string) (hfRepo, error) {
	kind := "models"
	if q.Type != nil && *q.Type != "" && *q.Type != "model" {
		if *q.Type != "dataset" {
			return hfRepo{}, fmt.Errorf("%w: only model and dataset repositories are served", httpx.ErrBadRequest)
		}
		kind = "datasets"
	}
	id := q.Name
	switch {
	case q.Organization != nil && *q.Organization != "":
		id = *q.Organization + "/" + q.Name
	case !strings.Contains(q.Name, "/"):
		id = actor + "/" + q.Name
	}
	if !parseID(id) || !strings.Contains(id, "/") {
		return hfRepo{}, fmt.Errorf("%w: %q is not a repository ID (<namespace>/<name>)", httpx.ErrBadRequest, id)
	}
	return newRepo(kind, id), nil
}

func (h *handler) readRepoRequest(r *http.Request) (hfRepo, error) {
	var q repoRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRequest)).Decode(&q); err != nil {
		return hfRepo{}, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err) //nolint:errorlint // a 400
	}
	return q.target(h.svc.Auth.Actor(r))
}

func (h *handler) endpoint(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

// createRepo creates a repository: a main branch with an empty first commit. One that exists is a 409, which
// huggingface_hub's create_repo(exist_ok=True) accepts.
func (h *handler) createRepo(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to create a repository", auth.ErrUnauthenticated))
		return
	}
	x, err := h.readRepoRequest(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	target, err := h.publisher(r, rp, x.prefix())
	if err != nil {
		h.fail(w, err)
		return
	}
	repoURL := h.endpoint(r, rp) + "/" + x.urlPrefix()
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		if _, err := h.svc.Artifacts.Get(ctx, target.ID, x.meta()+"refs/"+mainBranch); err == nil {
			return fmt.Errorf("%w: you already created this repository", artifact.ErrExists)
		} else if !errors.Is(err, artifact.ErrNotFound) {
			return err
		}
		s := &snapshot{Summary: "initial commit", Author: h.svc.Auth.Actor(r), Date: time.Now().UTC().Truncate(time.Millisecond), Files: []fileEntry{}}
		s.Commit = commitID(s)
		if err := h.putJSON(ctx, target, x.meta()+"commits/"+s.Commit+".json", s); err != nil {
			return err
		}
		return h.putJSON(ctx, target, x.meta()+"refs/"+mainBranch, refDoc{Commit: s.Commit})
	}, Name, "commit", target.Name, x.kind, x.id)
	if errors.Is(err, artifact.ErrExists) {
		w.Header().Set("X-Error-Message", "You already created this repository")
		writeJSON(w, http.StatusConflict, map[string]string{"error": "You already created this repository", "url": repoURL})
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "huggingface.repo.create", target.Name+"/"+x.prefix(), true, nil)
	writeJSON(w, http.StatusOK, map[string]string{"url": repoURL, "name": x.id, "id": x.id})
}

// deleteRepo deletes a repository: every commit, branch and file.
func (h *handler) deleteRepo(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to delete a repository", auth.ErrUnauthenticated))
		return
	}
	x, err := h.readRepoRequest(r)
	if err != nil {
		h.fail(w, err)
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, x.prefix(), auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		if _, err := h.svc.Artifacts.Get(ctx, target.ID, x.meta()+"refs/"+mainBranch); err != nil {
			if errors.Is(err, artifact.ErrNotFound) {
				return repoNotFound(x)
			}
			return err
		}
		// The branch goes first: a repository half deleted is gone, not broken.
		for _, prefix := range []string{x.meta() + "refs/", x.prefix(), x.meta()} {
			for {
				paths, err := h.svc.Artifacts.Paths(ctx, target.ID, prefix, 1000)
				if err != nil {
					return err
				}
				for _, p := range paths {
					if err := h.svc.Artifacts.Delete(ctx, target.ID, p.Path); err != nil && !errors.Is(err, artifact.ErrNotFound) {
						return err
					}
				}
				if len(paths) < 1000 {
					break
				}
			}
		}
		return nil
	}, Name, "commit", target.Name, x.kind, x.id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "huggingface.repo.delete", target.Name+"/"+x.prefix(), true, nil)
	writeJSON(w, http.StatusOK, map[string]any{})
}

// preupload tells huggingface_hub how to send each file of a commit: large or binary files through the LFS batch
// API, others in the commit itself. A file already in the branch is given with its blob ID, so an unchanged one
// is not sent again.
func (h *handler) preupload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, rev string) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, x.prefix())
	if err != nil {
		h.fail(w, err)
		return
	}
	if rev != mainBranch {
		h.fail(w, revisionNotFound(x, rev))
		return
	}
	s, err := h.localSnapshot(ctx, target, x, mainBranch)
	if err != nil {
		h.fail(w, err)
		return
	}
	var q struct {
		Files []struct {
			Path   string `json:"path"`
			Sample string `json:"sample"`
			Size   int64  `json:"size"`
		} `json:"files"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRequest)).Decode(&q); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	out := make([]map[string]any, 0, len(q.Files))
	for _, f := range q.Files {
		if !validFile(f.Path) {
			h.fail(w, fmt.Errorf("%w: %q is not a file path", httpx.ErrBadRequest, f.Path))
			return
		}
		sample, _ := base64.StdEncoding.DecodeString(f.Sample)
		mode := "regular"
		if f.Size >= lfsThreshold || bytes.IndexByte(sample, 0) >= 0 {
			mode = "lfs"
		}
		e := map[string]any{"path": f.Path, "uploadMode": mode, "shouldIgnore": false, "oid": nil}
		if old, ok := s.file(f.Path); ok {
			e["oid"] = old.BlobID
		}
		out = append(out, e)
	}
	writeJSON(w, http.StatusOK, map[string]any{"files": out, "commitOid": s.Commit})
}

// uploadToken is what a large file's upload URL carries: huggingface_hub sends the file there without its
// credentials, so the URL itself grants the upload of that file, for uploadTTL.
type uploadToken struct {
	Repo    int64  `json:"r"`
	Kind    string `json:"k"`
	ID      string `json:"i"`
	OID     string `json:"o"`
	Size    int64  `json:"s"`
	Actor   string `json:"a"`
	Expires int64  `json:"e"`
}

func (h *handler) uploadKey() ([]byte, error) {
	key := h.svc.Repos.Box().DeriveKey("huggingface-lfs-upload")
	if key == nil {
		return nil, errors.New("uploading large files needs a master key (see docs/configuration.md)")
	}
	return key, nil
}

func (h *handler) signUpload(t uploadToken) (string, error) {
	key, err := h.uploadKey()
	if err != nil {
		return "", err
	}
	b, _ := json.Marshal(t)
	m := hmac.New(sha256.New, key)
	m.Write(b)
	enc := base64.RawURLEncoding
	return enc.EncodeToString(b) + "." + enc.EncodeToString(m.Sum(nil)), nil
}

func (h *handler) openUpload(s string) (*uploadToken, error) {
	key, err := h.uploadKey()
	if err != nil {
		return nil, err
	}
	payload, sig, ok := strings.Cut(s, ".")
	enc := base64.RawURLEncoding
	b, err1 := enc.DecodeString(payload)
	got, err2 := enc.DecodeString(sig)
	if !ok || err1 != nil || err2 != nil {
		return nil, fmt.Errorf("%w: invalid upload URL", auth.ErrUnauthenticated)
	}
	m := hmac.New(sha256.New, key)
	m.Write(b)
	var t uploadToken
	if !hmac.Equal(got, m.Sum(nil)) || json.Unmarshal(b, &t) != nil {
		return nil, fmt.Errorf("%w: invalid upload URL", auth.ErrUnauthenticated)
	}
	if time.Now().Unix() > t.Expires {
		return nil, fmt.Errorf("%w: the upload URL has expired", auth.ErrUnauthenticated)
	}
	return &t, nil
}

func uploadPath(x hfRepo, oid string) string { return x.meta() + "uploads/" + oid }

// lfsBatch answers the Git LFS batch API for uploads: where to send each large file the repository does not have
// yet (an upload URL, valid for an hour), and nothing for those it has.
func (h *handler) lfsBatch(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, x.prefix())
	if err != nil {
		h.fail(w, err)
		return
	}
	var q struct {
		Operation string `json:"operation"`
		Objects   []struct {
			OID  string `json:"oid"`
			Size int64  `json:"size"`
		} `json:"objects"`
	}
	if err := json.NewDecoder(io.LimitReader(r.Body, maxRequest)).Decode(&q); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	if q.Operation != "upload" {
		h.fail(w, fmt.Errorf("%w: only uploads go through the batch API; download files from resolve URLs", httpx.ErrBadRequest))
		return
	}
	s, err := h.localSnapshot(ctx, target, x, mainBranch)
	if err != nil {
		h.fail(w, err)
		return
	}
	objects := make([]map[string]any, 0, len(q.Objects))
	for _, o := range q.Objects {
		if !oidRE.MatchString(o.OID) || o.Size < 0 {
			h.fail(w, fmt.Errorf("%w: invalid object %q", httpx.ErrBadRequest, o.OID))
			return
		}
		obj := map[string]any{"oid": o.OID, "size": o.Size, "authenticated": true}
		have, err := h.haveObject(ctx, target, x, s, o.OID)
		if err != nil {
			h.fail(w, err)
			return
		}
		if !have {
			tok, err := h.signUpload(uploadToken{Repo: target.ID, Kind: x.kind, ID: x.id, OID: o.OID, Size: o.Size,
				Actor: h.svc.Auth.Actor(r), Expires: time.Now().Add(uploadTTL).Unix()})
			if err != nil {
				h.fail(w, err)
				return
			}
			href := h.endpoint(r, rp) + "/api/lfs/" + x.kind + "/" + x.id + "/" + o.OID + "?token=" + url.QueryEscape(tok)
			obj["actions"] = map[string]any{"upload": map[string]any{"href": href, "expires_in": int(uploadTTL.Seconds())}}
		}
		objects = append(objects, obj)
	}
	w.Header().Set("Content-Type", "application/vnd.git-lfs+json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = json.NewEncoder(w).Encode(map[string]any{"transfer": "basic", "objects": objects, "hash_algo": "sha256"})
}

// haveObject reports whether a large file is in the repository's branch or uploaded for a commit.
func (h *handler) haveObject(ctx context.Context, target *repo.Repository, x hfRepo, s *snapshot, oid string) (bool, error) {
	if slices.ContainsFunc(s.Files, func(f fileEntry) bool { return f.LFS == oid }) {
		return true, nil
	}
	_, err := h.svc.Artifacts.Get(ctx, target.ID, uploadPath(x, oid))
	if errors.Is(err, artifact.ErrNotFound) {
		return false, nil
	}
	return err == nil, err
}

// lfsPut stores a large file sent to an upload URL lfsBatch gave, until a commit takes it.
func (h *handler) lfsPut(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, oid string) {
	ctx := r.Context()
	t, err := h.openUpload(r.URL.Query().Get("token"))
	if err != nil {
		h.fail(w, err)
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	if t.Repo != target.ID || t.Kind != x.kind || t.ID != x.id || t.OID != oid {
		h.fail(w, fmt.Errorf("%w: the upload URL is for another file", auth.ErrForbidden))
		return
	}
	u, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: t.Size, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer u.Discard(ctx)
	if u.Digest != "sha256:"+oid {
		h.fail(w, fmt.Errorf("%w: the file's SHA-256 is not %s", httpx.ErrBadRequest, oid))
		return
	}
	if _, err := h.svc.Artifacts.Put(ctx, target.ID, uploadPath(x, oid), u, artifact.PutOptions{
		ContentType: "application/octet-stream", Overwrite: true, UploadedBy: t.Actor}); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusOK)
}

// commitOp is a line of a commit: its header, or one operation.
type commitOp struct {
	Key   string `json:"key"`
	Value struct {
		Summary      string `json:"summary"`
		Description  string `json:"description"`
		ParentCommit string `json:"parentCommit"`
		Path         string `json:"path"`
		Content      string `json:"content"`
		Encoding     string `json:"encoding"`
		Algo         string `json:"algo"`
		OID          string `json:"oid"`
	} `json:"value"`
}

// change is a file a commit adds or changes: its content (uploaded) or a large file's.
type change struct {
	entry fileEntry
	upl   *blob.Upload // a small file's content
}

// commit creates a commit on main from huggingface_hub's NDJSON commit: small files in it (base64), large files
// uploaded before (lfsFile, by SHA-256), deleted files and folders. Unchanged files are carried over without being
// stored again. With a parentCommit that is no longer main's head, it is refused (412).
func (h *handler) commit(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, rev string) {
	ctx := r.Context()
	target, err := h.publisher(r, rp, x.prefix())
	if err != nil {
		h.fail(w, err)
		return
	}
	if rev != mainBranch {
		h.fail(w, revisionNotFound(x, rev))
		return
	}
	if v, _ := strconv.ParseBool(r.URL.Query().Get("create_pr")); v {
		h.fail(w, fmt.Errorf("%w: pull requests are not supported", httpx.ErrBadRequest))
		return
	}
	var header commitOp
	changes := map[string]*change{}
	deleted := map[string]bool{}
	deletedDirs := []string{}
	defer func() {
		for _, c := range changes {
			if c.upl != nil {
				c.upl.Discard(ctx)
			}
		}
	}()
	sc := bufio.NewScanner(r.Body)
	sc.Buffer(make([]byte, 0, 64<<10), maxCommitLine)
	for n := 0; sc.Scan(); n++ {
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		if n > maxCommitFiles {
			h.fail(w, fmt.Errorf("%w: more than %d operations in a commit", httpx.ErrBadRequest, maxCommitFiles))
			return
		}
		var op commitOp
		if err := json.Unmarshal(sc.Bytes(), &op); err != nil {
			h.fail(w, fmt.Errorf("%w: line %d: %v", httpx.ErrBadRequest, n+1, err)) //nolint:errorlint // a 400
			return
		}
		p := op.Value.Path
		if op.Key != "header" && op.Key != "deletedFolder" && !validFile(p) {
			h.fail(w, fmt.Errorf("%w: %q is not a file path", httpx.ErrBadRequest, p))
			return
		}
		switch op.Key {
		case "header":
			header = op
		case "file":
			if op.Value.Encoding != "base64" {
				h.fail(w, fmt.Errorf("%w: %s: only base64 content is accepted", httpx.ErrBadRequest, p))
				return
			}
			b, err := base64.StdEncoding.DecodeString(op.Value.Content)
			if err != nil {
				h.fail(w, fmt.Errorf("%w: %s: %v", httpx.ErrBadRequest, p, err)) //nolint:errorlint // a 400
				return
			}
			u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b)), MaxSize: target.Local.MaxUploadSize})
			if err != nil {
				h.fail(w, err)
				return
			}
			if old := changes[p]; old != nil && old.upl != nil {
				old.upl.Discard(ctx)
			}
			changes[p] = &change{entry: fileEntry{Path: p, Size: int64(len(b)), BlobID: gitBlobID(b)}, upl: u}
		case "lfsFile":
			if op.Value.Algo != "" && op.Value.Algo != "sha256" || !oidRE.MatchString(op.Value.OID) {
				h.fail(w, fmt.Errorf("%w: %s: a large file is named by its SHA-256", httpx.ErrBadRequest, p))
				return
			}
			changes[p] = &change{entry: fileEntry{Path: p, LFS: op.Value.OID}}
		case "deletedFile":
			deleted[p] = true
		case "deletedFolder":
			d := strings.TrimSuffix(p, "/")
			if !validFile(d) {
				h.fail(w, fmt.Errorf("%w: %q is not a folder path", httpx.ErrBadRequest, p))
				return
			}
			deletedDirs = append(deletedDirs, d+"/")
		default:
			h.fail(w, fmt.Errorf("%w: %q operations are not supported", httpx.ErrBadRequest, op.Key))
			return
		}
	}
	if err := sc.Err(); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	var s *snapshot
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		var err error
		s, err = h.applyCommit(r, target, x, header, changes, deleted, deletedDirs)
		return err
	}, Name, "commit", target.Name, x.kind, x.id)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("commit", "repo", target.Name, "repository", x.prefix(), "commit", s.Commit, "files", len(s.Files))
	h.svc.Audit.Audit(r, "huggingface.commit", target.Name+"/"+x.prefix()+s.Commit, true, map[string]any{"files": len(s.Files)})
	writeJSON(w, http.StatusOK, map[string]any{"success": true, "commitOid": s.Commit, "commitMessage": header.Value.Summary,
		"commitUrl": h.endpoint(r, rp) + "/" + x.urlPrefix() + "/commit/" + s.Commit, "pullRequestUrl": nil})
}

// applyCommit writes a commit, under the repository's lock.
func (h *handler) applyCommit(r *http.Request, target *repo.Repository, x hfRepo, header commitOp, changes map[string]*change,
	deleted map[string]bool, deletedDirs []string) (*snapshot, error) {
	ctx := r.Context()
	parent, err := h.localSnapshot(ctx, target, x, mainBranch)
	if err != nil {
		return nil, err
	}
	if pc := header.Value.ParentCommit; pc != "" && pc != parent.Commit {
		return nil, &hubError{"PreconditionFailed", fmt.Errorf("%w: %s is no longer the head of main (%s is)", errPrecondition, pc, parent.Commit)}
	}
	files := map[string]fileEntry{}
	for _, f := range parent.Files {
		files[f.Path] = f
	}
	for p := range files {
		if deleted[p] || slices.ContainsFunc(deletedDirs, func(d string) bool { return strings.HasPrefix(p, d) }) {
			delete(files, p)
		}
	}
	for p, c := range changes {
		if c.entry.LFS != "" {
			size, err := h.objectSize(ctx, target, x, parent, c.entry.LFS)
			if err != nil {
				return nil, err
			}
			c.entry.Size = size
			c.entry.BlobID = gitBlobID([]byte(lfsPointer(c.entry.LFS, size)))
		}
		files[p] = c.entry
	}
	s := &snapshot{Parent: parent.Commit, Summary: header.Value.Summary, Author: h.svc.Auth.Actor(r),
		Date: time.Now().UTC().Truncate(time.Millisecond), Files: make([]fileEntry, 0, len(files))}
	for _, f := range files {
		s.Files = append(s.Files, f)
	}
	slices.SortFunc(s.Files, func(a, b fileEntry) int { return strings.Compare(a.Path, b.Path) })
	s.Commit = commitID(s)
	for p := range changes {
		for _, dst := range []*repo.Repository{target} {
			if err := h.svc.Auth.Authorize(r, dst, x.filePath(s.Commit, p), auth.Deploy); err != nil {
				return nil, err
			}
		}
	}
	opts := artifact.PutOptions{ContentType: "application/octet-stream", Package: &artifact.Package{PURL: purlOf(x, s.Commit)},
		UploadedBy: h.svc.Auth.Actor(r)}
	for _, f := range s.Files {
		p := x.filePath(s.Commit, f.Path)
		c := changes[f.Path]
		switch {
		case c != nil && c.upl != nil:
			_, err = h.svc.Artifacts.Put(ctx, target.ID, p, c.upl, opts)
		case c != nil:
			_, err = h.svc.Artifacts.Link(ctx, target.ID, p, "sha256:"+f.LFS, opts)
		case f.LFS != "":
			// An unchanged large file, by its content: the parent's copy may be gone (cleanup).
			_, err = h.svc.Artifacts.Link(ctx, target.ID, p, "sha256:"+f.LFS, opts)
		default:
			var old *artifact.Artifact
			if old, err = h.svc.Artifacts.Get(ctx, target.ID, x.filePath(parent.Commit, f.Path)); err == nil {
				_, err = h.svc.Artifacts.Link(ctx, target.ID, p, old.Digest, opts)
			}
		}
		if err != nil {
			return nil, fmt.Errorf("store %s: %w", f.Path, err)
		}
	}
	if err := h.putJSON(ctx, target, x.meta()+"commits/"+s.Commit+".json", s); err != nil {
		return nil, err
	}
	if err := h.putJSON(ctx, target, x.meta()+"refs/"+mainBranch, refDoc{Commit: s.Commit}); err != nil {
		return nil, err
	}
	for _, c := range changes {
		if c.entry.LFS != "" {
			_ = h.svc.Artifacts.Delete(ctx, target.ID, uploadPath(x, c.entry.LFS))
		}
	}
	return s, nil
}

// objectSize returns the size of a large file a commit takes: uploaded for it, or already in the branch.
func (h *handler) objectSize(ctx context.Context, target *repo.Repository, x hfRepo, parent *snapshot, oid string) (int64, error) {
	if i := slices.IndexFunc(parent.Files, func(f fileEntry) bool { return f.LFS == oid }); i >= 0 {
		return parent.Files[i].Size, nil
	}
	a, err := h.svc.Artifacts.Get(ctx, target.ID, uploadPath(x, oid))
	if errors.Is(err, artifact.ErrNotFound) {
		return 0, fmt.Errorf("%w: the large file %s was not uploaded", httpx.ErrBadRequest, oid)
	}
	if err != nil {
		return 0, err
	}
	return a.Size, nil
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
// deploy target.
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local huggingface repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
