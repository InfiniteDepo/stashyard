// SPDX-License-Identifier: Apache-2.0

package docker

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func (h *handler) getBlob(w http.ResponseWriter, r *http.Request, t *target) {
	if err := h.authorize(r, t.rp, t.image+"/"+dirBlobs, auth.Read); err != nil {
		writeError(w, h.svc, err)
		return
	}
	a, err := h.findBlob(r, t.rp, t.image, t.ref, 0)
	if err != nil {
		writeError(w, h.svc, unknown(err, "BLOB_UNKNOWN", "blob "+t.ref))
		return
	}
	w.Header().Set("Docker-Content-Digest", a.Digest)
	format.ServeArtifact(w, r, h.svc, t.rp, a)
}

// findBlob resolves a layer or config in rp: from storage, the upstream, or the members of a virtual repository.
func (h *handler) findBlob(r *http.Request, rp *repo.Repository, image, digest string, depth int) (*artifact.Artifact, error) {
	switch rp.Kind {
	case repo.Remote:
		return h.remoteBlob(r.Context(), rp, image, digest)
	case repo.Virtual:
		return h.inMembers(r, rp, image+"/"+dirBlobs, depth, func(m *repo.Repository) (*artifact.Artifact, error) {
			return h.findBlob(r, m, image, digest, depth+1)
		})
	}
	return h.svc.Artifacts.Get(r.Context(), rp.ID, image+"/"+dirBlobs+"/"+digest)
}

func (h *handler) deleteBlob(w http.ResponseWriter, r *http.Request, t *target) {
	if err := h.authorize(r, t.rp, t.image+"/"+dirBlobs, auth.Delete); err != nil {
		writeError(w, h.svc, err)
		return
	}
	if t.rp.Kind != repo.Local {
		writeError(w, h.svc, errCode{http.StatusMethodNotAllowed, "UNSUPPORTED", "delete from the local repository instead"})
		return
	}
	if err := h.svc.Artifacts.Delete(r.Context(), t.rp.ID, t.path(dirBlobs, t.ref)); err != nil {
		writeError(w, h.svc, unknown(err, "BLOB_UNKNOWN", "blob "+t.ref))
		return
	}
	h.svc.Audit.Audit(r, "artifact.delete", t.rp.Name+"/"+t.path(dirBlobs, t.ref), true, nil)
	w.WriteHeader(http.StatusAccepted)
}

// storeBlob records an ingested upload as a blob of the image.
func (h *handler) storeBlob(ctx context.Context, r *http.Request, rp *repo.Repository, t *target, u *blob.Upload) error {
	_, err := h.svc.Artifacts.Put(ctx, rp.ID, t.path(dirBlobs, u.Digest), u, artifact.PutOptions{
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r), // the same digest is the same content
	})
	return err
}

func (h *handler) blobCreated(w http.ResponseWriter, t *target, digest string) {
	w.Header().Set("Location", "/v2/"+t.rp.Name+"/"+t.image+"/blobs/"+digest)
	w.Header().Set("Docker-Content-Digest", digest)
	w.WriteHeader(http.StatusCreated)
}

// startUpload handles POST .../blobs/uploads/: a cross-repository mount, a monolithic upload (?digest= with the
// body), or the start of a chunked upload.
func (h *handler) startUpload(w http.ResponseWriter, r *http.Request, t *target) {
	ctx := r.Context()
	rp, err := h.deployTarget(r, t.rp, t.image+"/"+dirBlobs)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	q := r.URL.Query()
	if mount := q.Get("mount"); mount != "" && validDigest(mount) {
		if h.mount(r, rp, t, mount, q.Get("from")) {
			h.blobCreated(w, t, mount)
			return
		}
		// Not mountable: fall through and let the client upload the content.
	}
	if d := q.Get("digest"); d != "" {
		if !validDigest(d) {
			writeError(w, h.svc, errCode{http.StatusBadRequest, "DIGEST_INVALID", "digest must be sha256:<hex>"})
			return
		}
		u, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Digest: d, Size: r.ContentLength, MaxSize: rp.Local.MaxUploadSize})
		if err != nil {
			writeError(w, h.svc, err)
			return
		}
		if err := h.storeBlob(ctx, r, rp, t, u); err != nil {
			writeError(w, h.svc, err)
			return
		}
		h.blobCreated(w, t, d)
		return
	}
	sess, err := h.svc.Blobs.StartSession(ctx, rp.ID, t.image)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	h.uploadAccepted(w, t, sess, http.StatusAccepted)
}

// mount links a blob the caller can read in another image (from is "<repository>/<image>") into the target
// image, without copying it.
func (h *handler) mount(r *http.Request, rp *repo.Repository, t *target, digest, from string) bool {
	ctx := r.Context()
	srcRepo, srcImage, ok := strings.Cut(from, "/")
	if !ok || !imageRE.MatchString(srcImage) {
		return false
	}
	src, err := h.svc.Repos.Get(ctx, srcRepo)
	if err != nil || src.Format != Name || src.Kind != repo.Local {
		return false
	}
	path := srcImage + "/" + dirBlobs + "/" + digest
	if h.authorize(r, src, path, auth.Read) != nil {
		return false
	}
	if _, err := h.svc.Artifacts.Get(ctx, src.ID, path); err != nil {
		return false
	}
	_, err = h.svc.Artifacts.Link(ctx, rp.ID, t.path(dirBlobs, digest), digest, artifact.PutOptions{
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r),
	})
	if err != nil {
		h.svc.Log.Warn("blob mount failed; asking for an upload", "digest", digest, "err", err)
		return false
	}
	return true
}

// uploadAccepted reports the upload's location and progress.
func (h *handler) uploadAccepted(w http.ResponseWriter, t *target, sess *blob.Session, status int) {
	w.Header().Set("Location", "/v2/"+t.rp.Name+"/"+t.image+"/blobs/uploads/"+sess.ID)
	w.Header().Set("Docker-Upload-UUID", sess.ID)
	end := sess.Size - 1
	if end < 0 {
		end = 0
	}
	w.Header().Set("Range", fmt.Sprintf("0-%d", end))
	w.Header().Set("Content-Length", "0")
	w.WriteHeader(status)
}

// session loads the upload named in the path, checking that it belongs to the image.
func (h *handler) session(r *http.Request, t *target) (*repo.Repository, *blob.Session, error) {
	rp, err := h.deployTarget(r, t.rp, t.image+"/"+dirBlobs)
	if err != nil {
		return nil, nil, err
	}
	sess, err := h.svc.Blobs.Session(r.Context(), rp.ID, t.ref)
	if err == nil && sess.Scope != t.image {
		err = blob.ErrSessionNotFound
	}
	return rp, sess, err
}

// chunkOffset reads the start of a Content-Range ("start-end" or "bytes start-end/total"); -1 if absent.
func chunkOffset(r *http.Request) (int64, error) {
	cr := strings.TrimSpace(r.Header.Get("Content-Range"))
	if cr == "" {
		return -1, nil
	}
	cr = strings.TrimPrefix(cr, "bytes ")
	start, _, ok := strings.Cut(cr, "-")
	n, err := strconv.ParseInt(start, 10, 64)
	if !ok || err != nil || n < 0 {
		return 0, errCode{http.StatusRequestedRangeNotSatisfiable, "BLOB_UPLOAD_INVALID", "invalid Content-Range " + cr}
	}
	return n, nil
}

func (h *handler) patchUpload(w http.ResponseWriter, r *http.Request, t *target) {
	rp, sess, err := h.session(r, t)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	offset, err := chunkOffset(r)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	sess, err = h.svc.Blobs.AppendChunk(r.Context(), rp.ID, sess.ID, offset, r.Body, rp.Local.MaxUploadSize)
	if err != nil {
		if errors.Is(err, blob.ErrBadOffset) && sess != nil {
			w.Header().Set("Range", fmt.Sprintf("0-%d", max(sess.Size-1, 0)))
		}
		writeError(w, h.svc, err)
		return
	}
	h.uploadAccepted(w, t, sess, http.StatusAccepted)
}

// finishUpload completes an upload with PUT ?digest=, taking an optional last chunk in the body.
func (h *handler) finishUpload(w http.ResponseWriter, r *http.Request, t *target) {
	ctx := r.Context()
	rp, sess, err := h.session(r, t)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	d := r.URL.Query().Get("digest")
	if !validDigest(d) {
		writeError(w, h.svc, errCode{http.StatusBadRequest, "DIGEST_INVALID", "finish the upload with ?digest=sha256:<hex>"})
		return
	}
	var u *blob.Upload
	if len(sess.Parts) == 0 {
		// The whole blob in this request (POST then PUT): no need to go through parts.
		u, err = h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Digest: d, Size: r.ContentLength, MaxSize: rp.Local.MaxUploadSize})
	} else {
		if r.ContentLength != 0 {
			offset, oerr := chunkOffset(r)
			if oerr != nil {
				writeError(w, h.svc, oerr)
				return
			}
			if sess, err = h.svc.Blobs.AppendChunk(ctx, rp.ID, sess.ID, offset, r.Body, rp.Local.MaxUploadSize); err != nil {
				writeError(w, h.svc, err)
				return
			}
		}
		u, err = h.svc.Blobs.FinishSession(ctx, sess, blob.Expect{Digest: d, Size: -1})
	}
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	if err := h.storeBlob(ctx, r, rp, t, u); err != nil {
		writeError(w, h.svc, err)
		return
	}
	if err := h.svc.Blobs.DeleteSession(ctx, rp.ID, sess.ID); err != nil && !errors.Is(err, blob.ErrSessionNotFound) {
		h.svc.Log.Warn("could not remove a finished upload session", "id", sess.ID, "err", err)
	}
	h.blobCreated(w, t, d)
}

func (h *handler) uploadStatus(w http.ResponseWriter, r *http.Request, t *target) {
	_, sess, err := h.session(r, t)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	h.uploadAccepted(w, t, sess, http.StatusNoContent)
}

func (h *handler) cancelUpload(w http.ResponseWriter, r *http.Request, t *target) {
	rp, sess, err := h.session(r, t)
	if err != nil {
		writeError(w, h.svc, err)
		return
	}
	if err := h.svc.Blobs.DeleteSession(r.Context(), rp.ID, sess.ID); err != nil {
		writeError(w, h.svc, err)
		return
	}
	w.WriteHeader(http.StatusNoContent)
}
