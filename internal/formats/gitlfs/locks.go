// SPDX-License-Identifier: Apache-2.0

package gitlfs

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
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
	// locksDir holds a repository's locks, one JSON document per locked path.
	locksDir = dirMeta + "/locks/"
	// maxLockPath caps a locked path's length, and maxLockBody a lock request's body.
	maxLockPath = 4096
	maxLockBody = 64 << 10
	// defaultLockLimit and maxLockLimit bound a page of locks.
	defaultLockLimit = 100
	maxLockLimit     = 500
)

// lock is a locked file, as the locking API gives it.
type lock struct {
	ID       string    `json:"id"`
	Path     string    `json:"path"`
	LockedAt time.Time `json:"locked_at"`
	Owner    struct {
		Name string `json:"name"`
	} `json:"owner"`
}

// lockID names a path's lock: a path has at most one.
func lockID(p string) string {
	s := sha256.Sum256([]byte(p))
	return hex.EncodeToString(s[:20])
}

func lockPath(id string) string { return locksDir + id + ".json" }

func validLockID(id string) bool {
	if len(id) != 40 {
		return false
	}
	_, err := hex.DecodeString(id)
	return err == nil && strings.ToLower(id) == id
}

// lockRepo resolves where rp's locks are kept, after checking action on rp and there: a local repository's own, or
// a virtual repository's default deploy target's. Remote repositories have none.
func (h *handler) lockRepo(r *http.Request, rp *repo.Repository, p string, action auth.Action) (*repo.Repository, error) {
	if rp.Kind == repo.Remote {
		return nil, fmt.Errorf("%w: remote repositories have no locks", errNotImplemented)
	}
	if action != auth.Read && h.svc.Auth.Actor(r) == "anonymous" {
		return nil, fmt.Errorf("%w: log in to lock files", auth.ErrUnauthenticated)
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		if rp.Kind == repo.Virtual && action == auth.Read {
			return nil, fmt.Errorf("%w: %v", errNotImplemented, err) //nolint:errorlint // a 501: no locks to list
		}
		return nil, err
	}
	if err := h.authorizeAll(r, []*repo.Repository{rp, target}, p, action); err != nil {
		return nil, err
	}
	return target, nil
}

func (h *handler) readLock(ctx context.Context, rp *repo.Repository, id string) (*lock, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, lockPath(id))
	if err != nil {
		return nil, err
	}
	return h.lockOf(ctx, a)
}

// lockOf reads a stored lock.
func (h *handler) lockOf(ctx context.Context, a *artifact.Artifact) (*lock, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	b, err := io.ReadAll(io.LimitReader(rc, maxLockBody))
	if err != nil {
		return nil, err
	}
	var l lock
	if err := json.Unmarshal(b, &l); err != nil {
		return nil, fmt.Errorf("lock %s: %w", a.Path, err)
	}
	return &l, nil
}

func decodeBody(r *http.Request, v any) error {
	if err := json.NewDecoder(io.LimitReader(r.Body, maxLockBody)).Decode(v); err != nil && !errors.Is(err, io.EOF) {
		return fmt.Errorf("%w: %v", httpx.ErrBadRequest, err) //nolint:errorlint // a 400
	}
	return nil
}

// createLock locks a path for the caller; a path someone holds already is a 409 with their lock.
func (h *handler) createLock(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	var q struct {
		Path string `json:"path"`
	}
	if err := decodeBody(r, &q); err != nil {
		h.fail(w, err)
		return
	}
	if q.Path == "" || len(q.Path) > maxLockPath || strings.ContainsRune(q.Path, 0) {
		h.fail(w, fmt.Errorf("%w: a lock needs a path", httpx.ErrBadRequest))
		return
	}
	target, err := h.lockRepo(r, rp, q.Path, auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	l := &lock{ID: lockID(q.Path), Path: q.Path, LockedAt: time.Now().UTC().Truncate(time.Second)}
	l.Owner.Name = h.svc.Auth.Actor(r)
	var held *lock
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		old, err := h.readLock(ctx, target, l.ID)
		switch {
		case err == nil:
			held = old
			return nil
		case !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		b, _ := json.Marshal(l)
		u, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		_, err = h.svc.Artifacts.Put(ctx, target.ID, lockPath(l.ID), u, artifact.PutOptions{ContentType: "application/json",
			UploadedBy: l.Owner.Name})
		return err
	}, Name, "locks", target.Name)
	if err != nil {
		h.fail(w, err)
		return
	}
	if held != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"lock": held, "message": "already locked"})
		return
	}
	h.svc.Audit.Audit(r, "gitlfs.lock", target.Name+"/"+l.Path, true, nil)
	writeJSON(w, http.StatusCreated, map[string]any{"lock": l})
}

// locks returns a page of target's locks after cursor (a lock ID), at most limit, in ID order, and the next page's
// cursor (empty after the last page).
func (h *handler) locks(ctx context.Context, target *repo.Repository, cursor string, limit int) ([]*lock, string, error) {
	after := ""
	if cursor != "" {
		if !validLockID(cursor) {
			return nil, "", fmt.Errorf("%w: invalid cursor", httpx.ErrBadRequest)
		}
		after = lockPath(cursor)
	}
	page, err := h.svc.Artifacts.List(ctx, target.ID, locksDir, after, limit+1)
	if err != nil {
		return nil, "", err
	}
	next := ""
	if len(page) > limit {
		page = page[:limit]
		next = strings.TrimSuffix(strings.TrimPrefix(page[limit-1].Path, locksDir), ".json")
	}
	out := make([]*lock, 0, len(page))
	for _, a := range page {
		l, err := h.lockOf(ctx, a)
		if err != nil {
			return nil, "", err
		}
		out = append(out, l)
	}
	return out, next, nil
}

func lockLimit(s string) (int, error) {
	if s == "" {
		return defaultLockLimit, nil
	}
	n, err := strconv.Atoi(s)
	if err != nil || n < 1 {
		return 0, fmt.Errorf("%w: invalid limit", httpx.ErrBadRequest)
	}
	return min(n, maxLockLimit), nil
}

// listLocks lists locks, all or those of a path or an ID.
func (h *handler) listLocks(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	q := r.URL.Query()
	target, err := h.lockRepo(r, rp, "", auth.Read)
	if err != nil {
		h.fail(w, err)
		return
	}
	limit, err := lockLimit(q.Get("limit"))
	if err != nil {
		h.fail(w, err)
		return
	}
	var out []*lock
	next := ""
	if p, id := q.Get("path"), q.Get("id"); p != "" || id != "" {
		if p != "" {
			if id != "" && id != lockID(p) {
				writeJSON(w, http.StatusOK, map[string]any{"locks": []*lock{}})
				return
			}
			id = lockID(p)
		}
		if validLockID(id) {
			l, err := h.readLock(ctx, target, id)
			switch {
			case err == nil:
				out = append(out, l)
			case !errors.Is(err, artifact.ErrNotFound):
				h.fail(w, err)
				return
			}
		}
	} else if out, next, err = h.locks(ctx, target, q.Get("cursor"), limit); err != nil {
		h.fail(w, err)
		return
	}
	if out == nil {
		out = []*lock{}
	}
	resp := map[string]any{"locks": out}
	if next != "" {
		resp["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

// verifyLocks gives a push the locks it may overwrite (the caller's) and those it may not (others').
func (h *handler) verifyLocks(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	var q struct {
		Cursor string `json:"cursor"`
		Limit  int    `json:"limit"`
	}
	if err := decodeBody(r, &q); err != nil {
		h.fail(w, err)
		return
	}
	target, err := h.lockRepo(r, rp, "", auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	limit := defaultLockLimit
	if q.Limit > 0 {
		limit = min(q.Limit, maxLockLimit)
	}
	all, next, err := h.locks(ctx, target, q.Cursor, limit)
	if err != nil {
		h.fail(w, err)
		return
	}
	actor := h.svc.Auth.Actor(r)
	ours, theirs := []*lock{}, []*lock{}
	for _, l := range all {
		if l.Owner.Name == actor {
			ours = append(ours, l)
		} else {
			theirs = append(theirs, l)
		}
	}
	resp := map[string]any{"ours": ours, "theirs": theirs}
	if next != "" {
		resp["next_cursor"] = next
	}
	writeJSON(w, http.StatusOK, resp)
}

// unlock removes a lock: the caller's own, or with force another's (which needs the delete permission).
func (h *handler) unlock(w http.ResponseWriter, r *http.Request, rp *repo.Repository, id string) {
	ctx := r.Context()
	var q struct {
		Force bool `json:"force"`
	}
	if err := decodeBody(r, &q); err != nil {
		h.fail(w, err)
		return
	}
	if !validLockID(id) {
		h.fail(w, fmt.Errorf("%w: lock %s", httpx.ErrNotFound, id))
		return
	}
	target, err := h.lockRepo(r, rp, "", auth.Deploy)
	if err != nil {
		h.fail(w, err)
		return
	}
	actor := h.svc.Auth.Actor(r)
	var l *lock
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		var err error
		if l, err = h.readLock(ctx, target, id); err != nil {
			if errors.Is(err, artifact.ErrNotFound) {
				return fmt.Errorf("%w: lock %s", httpx.ErrNotFound, id)
			}
			return err
		}
		if err := h.authorizeAll(r, []*repo.Repository{rp, target}, l.Path, auth.Deploy); err != nil {
			return err
		}
		if l.Owner.Name != actor {
			if !q.Force {
				return fmt.Errorf("%w: %s holds the lock on %s (unlock with --force)", auth.ErrForbidden, l.Owner.Name, l.Path)
			}
			if err := h.authorizeAll(r, []*repo.Repository{rp, target}, l.Path, auth.Delete); err != nil {
				return err
			}
		}
		return h.svc.Artifacts.Delete(ctx, target.ID, lockPath(id))
	}, Name, "locks", target.Name)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "gitlfs.unlock", target.Name+"/"+l.Path, true, map[string]any{"force": l.Owner.Name != actor})
	writeJSON(w, http.StatusOK, map[string]any{"lock": l})
}
