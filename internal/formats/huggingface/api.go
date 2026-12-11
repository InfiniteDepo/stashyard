// SPDX-License-Identifier: Apache-2.0

package huggingface

import (
	"context"
	"crypto/sha1" //nolint:gosec // git names blobs by SHA-1
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// fileEntry is a file of a commit.
type fileEntry struct {
	Path   string `json:"path"`
	Size   int64  `json:"size"`
	BlobID string `json:"blobId"`        // the git blob ID: of the content, or of a large file's LFS pointer
	LFS    string `json:"lfs,omitempty"` // a large file's SHA-256
}

// etag is how the Hub tags a file: a large file by its SHA-256, another by its git blob ID.
func (f fileEntry) etag() string {
	if f.LFS != "" {
		return f.LFS
	}
	return f.BlobID
}

// snapshot is a repository at a commit.
type snapshot struct {
	Commit  string      `json:"commit"`
	Parent  string      `json:"parent,omitempty"`
	Summary string      `json:"summary,omitempty"`
	Author  string      `json:"author,omitempty"`
	Date    time.Time   `json:"date"`
	Files   []fileEntry `json:"files"`

	info []byte           // a remote's upstream information, served as it is
	rp   *repo.Repository // the repository the snapshot is in
}

func (s *snapshot) file(p string) (fileEntry, bool) {
	i := slices.IndexFunc(s.Files, func(f fileEntry) bool { return f.Path == p })
	if i < 0 {
		return fileEntry{}, false
	}
	return s.Files[i], true
}

// gitBlobID is git's ID of a blob with content b.
func gitBlobID(b []byte) string {
	h := sha1.New() //nolint:gosec // git names blobs by SHA-1
	_, _ = fmt.Fprintf(h, "blob %d\x00", len(b))
	h.Write(b)
	return hex.EncodeToString(h.Sum(nil))
}

// lfsPointer is the Git LFS pointer a large file is stored in git as.
func lfsPointer(oid string, size int64) string {
	return "version https://git-lfs.github.com/spec/v1\noid sha256:" + oid + "\nsize " + strconv.FormatInt(size, 10) + "\n"
}

// snapshotOf finds a repository at a revision in rp. Through a virtual repository, the first member that has the
// repository answers; a remote member never answers for a repository a local member has (dependency confusion).
func (h *handler) snapshotOf(r *http.Request, rp *repo.Repository, x hfRepo, rev string, depth int, localOnly bool) (*snapshot, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.localSnapshot(ctx, rp, x, rev)
	case repo.Remote:
		if localOnly {
			return nil, repoNotFound(x)
		}
		return h.remoteSnapshot(ctx, rp, x, rev)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, repoNotFound(x)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), x, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr, notFound error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, x.prefix(), auth.Read) != nil {
				continue
			}
			s, err := h.snapshotOf(r, m, x, rev, depth+1, localOnly)
			if err == nil {
				return s, nil
			}
			var he *hubError
			switch {
			case !isNotFound(err) && firstErr == nil:
				firstErr = err
			case errors.As(err, &he) && he.code == "RevisionNotFound" || notFound == nil:
				notFound = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		if notFound != nil {
			return nil, notFound
		}
		return nil, repoNotFound(x)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// hosts reports whether a local repository among members (or nested in virtual members) has the repository,
// whatever the caller may read.
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, x hfRepo, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			_, err := h.svc.Artifacts.Get(ctx, m.ID, x.meta()+"refs/"+mainBranch)
			if err == nil {
				return true, nil
			}
			if !errors.Is(err, artifact.ErrNotFound) {
				return false, err
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), x, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

func hubTime(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000Z") }

// info serves a repository's information at a revision, with its files (siblings); with blobs=true, their sizes,
// blob IDs and large files' SHA-256s.
func (h *handler) info(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, rev string) {
	if err := h.svc.Auth.Authorize(r, rp, x.prefix(), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	s, err := h.snapshotOf(r, rp, x, rev, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if s.info != nil {
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		_, _ = w.Write(s.info)
		return
	}
	blobs := r.URL.Query().Get("blobs") == "true"
	siblings := make([]map[string]any, 0, len(s.Files))
	for _, f := range s.Files {
		sib := map[string]any{"rfilename": f.Path}
		if blobs {
			sib["size"], sib["blobId"] = f.Size, f.BlobID
			if f.LFS != "" {
				sib["lfs"] = map[string]any{"sha256": f.LFS, "size": f.Size, "pointerSize": len(lfsPointer(f.LFS, f.Size))}
			}
		}
		siblings = append(siblings, sib)
	}
	author, _, _ := strings.Cut(x.id, "/")
	doc := map[string]any{"_id": s.Commit[:24], "id": x.id, "author": author, "sha": s.Commit,
		"lastModified": hubTime(s.Date), "private": !rp.AnonymousRead, "disabled": false, "gated": false,
		"tags": []string{}, "downloads": 0, "likes": 0, "siblings": siblings}
	if x.kind == "models" {
		doc["modelId"] = x.id
	}
	writeJSON(w, http.StatusOK, doc)
}

// tree lists a folder of a repository at a revision: its files and folders, or with recursive=true everything
// below it.
func (h *handler) tree(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, rev, dir string) {
	if err := h.svc.Auth.Authorize(r, rp, x.prefix(), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if dir != "" && !validFile(dir) {
		h.fail(w, entryNotFound(x, dir))
		return
	}
	s, err := h.snapshotOf(r, rp, x, rev, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	recursive, _ := strconv.ParseBool(r.URL.Query().Get("recursive"))
	prefix := ""
	if dir != "" {
		prefix = dir + "/"
	}
	out := []map[string]any{}
	dirs := map[string]bool{}
	for _, f := range s.Files {
		rest, ok := strings.CutPrefix(f.Path, prefix)
		if !ok {
			continue
		}
		parts := strings.Split(rest, "/")
		for i := 1; i < len(parts); i++ {
			if !recursive && i > 1 {
				break
			}
			d := prefix + strings.Join(parts[:i], "/")
			if !dirs[d] {
				dirs[d] = true
				out = append(out, map[string]any{"type": "directory", "oid": "", "size": 0, "path": d})
			}
		}
		if !recursive && len(parts) > 1 {
			continue
		}
		e := map[string]any{"type": "file", "oid": f.BlobID, "size": f.Size, "path": f.Path}
		if f.LFS != "" {
			e["lfs"] = map[string]any{"oid": f.LFS, "size": f.Size, "pointerSize": len(lfsPointer(f.LFS, f.Size))}
		}
		out = append(out, e)
	}
	if dir != "" && len(out) == 0 {
		h.fail(w, entryNotFound(x, dir))
		return
	}
	slices.SortFunc(out, func(a, b map[string]any) int { return strings.Compare(a["path"].(string), b["path"].(string)) })
	writeJSON(w, http.StatusOK, out)
}

// resolveFile serves a file at a revision, through the vulnerability gate, with the headers huggingface_hub reads:
// the commit (X-Repo-Commit), the file's tag (X-Linked-Etag) and size (X-Linked-Size).
func (h *handler) resolveFile(w http.ResponseWriter, r *http.Request, rp *repo.Repository, x hfRepo, rev, file string) {
	if err := h.svc.Auth.Authorize(r, rp, x.prefix(), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	s, err := h.snapshotOf(r, rp, x, rev, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	f, ok := s.file(file)
	if !ok {
		h.fail(w, entryNotFound(x, file))
		return
	}
	p := x.filePath(s.Commit, file)
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	w.Header().Set("X-Repo-Commit", s.Commit)
	w.Header().Set("X-Linked-Etag", `"`+f.etag()+`"`)
	w.Header().Set("X-Linked-Size", strconv.FormatInt(f.Size, 10))
	a, err := h.svc.Artifacts.Get(r.Context(), s.rp.ID, p)
	if errors.Is(err, artifact.ErrNotFound) && s.rp.Kind == repo.Remote {
		if r.Method == http.MethodHead {
			// huggingface_hub asks for a file's metadata first, and gives up after 10 seconds: answer from the
			// upstream's information, and start the download, which the GET that follows joins.
			go func(ctx context.Context) {
				if _, err := h.remoteFile(ctx, s.rp, x, s.Commit, f); err != nil {
					h.svc.Log.Warn("background fetch failed", "repo", s.rp.Name, "path", p, "err", err)
				}
			}(context.WithoutCancel(r.Context()))
			w.Header().Set("ETag", `"`+f.etag()+`"`)
			w.Header().Set("Content-Type", "application/octet-stream")
			w.Header().Set("Content-Length", strconv.FormatInt(f.Size, 10))
			w.Header().Set("Accept-Ranges", "bytes")
			w.WriteHeader(http.StatusOK)
			return
		}
		a, err = h.remoteFile(r.Context(), s.rp, x, s.Commit, f)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// whoami answers for the caller, as huggingface_hub checks a token.
func (h *handler) whoami(w http.ResponseWriter, r *http.Request, _ *repo.Repository) {
	actor := h.svc.Auth.Actor(r)
	if actor == "anonymous" {
		h.fail(w, fmt.Errorf("%w: invalid credentials in Authorization header", auth.ErrUnauthenticated))
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"type": "user", "id": actor, "name": actor, "fullname": actor,
		"isPro": false, "orgs": []any{}, "auth": map[string]any{"type": "access_token",
			"accessToken": map[string]any{"displayName": "stashyard", "role": "write"}}})
}

// readJSON reads a small JSON artifact.
func (h *handler) readJSON(ctx context.Context, rp *repo.Repository, p string, v any) error {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil {
		return err
	}
	b, err := h.read(ctx, a, maxMetadata)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}
