// SPDX-License-Identifier: Apache-2.0

package maven

import (
	"bytes"
	"crypto/md5"  //nolint:gosec // see maven.go
	"crypto/sha1" //nolint:gosec // see maven.go
	"crypto/sha512"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"path"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func newSHA1() hash.Hash { return sha1.New() } //nolint:gosec // see maven.go

func newMD5() hash.Hash { return md5.New() } //nolint:gosec // see maven.go

func newSHA512() hash.Hash { return sha512.New() }

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
// deploy target, and checks the caller may deploy there.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository, p string) (*repo.Repository, error) {
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Deploy); err != nil {
		return nil, err
	}
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		if err := h.svc.Auth.Authorize(r, target, p, auth.Deploy); err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local || rp.Format != Name {
		return nil, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}

func (h *handler) put(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	base, sumType, isSum := splitChecksum(p)
	rp, err := h.deployTarget(r, rp, base)
	if err != nil {
		h.fail(w, err)
		return
	}
	switch {
	case isSum:
		h.putChecksum(w, r, rp, base, sumType)
	case path.Base(p) == metadataFile:
		h.putMetadata(w, r, rp, p)
	default:
		h.deploy(w, r, rp, p)
	}
}

// putChecksum accepts a checksum file a client uploads after the file it describes. Checksums are computed, not
// stored, so the upload only verifies the stored file: a mismatch means the file was corrupted on the way in.
func (h *handler) putChecksum(w http.ResponseWriter, r *http.Request, rp *repo.Repository, base, sumType string) {
	body, err := io.ReadAll(io.LimitReader(r.Body, 1024))
	if err != nil {
		h.fail(w, err)
		return
	}
	if path.Base(base) == metadataFile {
		w.WriteHeader(http.StatusCreated) // metadata is generated, with its own checksums
		return
	}
	f := strings.Fields(string(body))
	if len(f) == 0 {
		h.fail(w, fmt.Errorf("%w: empty checksum", httpx.ErrBadRequest))
		return
	}
	a, err := h.svc.Artifacts.Get(r.Context(), rp.ID, base)
	if errors.Is(err, artifact.ErrNotFound) {
		w.WriteHeader(http.StatusCreated) // nothing to check yet
		return
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	sums, err := h.sums(r.Context(), a)
	if err != nil {
		h.fail(w, err)
		return
	}
	if !strings.EqualFold(f[0], sums[sumType]) {
		h.fail(w, fmt.Errorf("%w: %s checksum %s does not match the stored file (%s)", httpx.ErrBadRequest, sumType,
			f[0], sums[sumType]))
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// putMetadata stores an uploaded group maven-metadata.xml (a group's plugin prefixes), the only kind that is not
// generated from the stored files; other uploaded metadata is accepted and dropped.
func (h *handler) putMetadata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	body, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxMetadata))
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %s is over %d bytes", blob.ErrTooLarge, metadataFile, maxMetadata))
		return
	}
	doc, err := parseMetadata(body)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %w: %w", httpx.ErrBadRequest, errNotMetadata, err))
		return
	}
	if !groupMetadata(doc) {
		// Artifact and snapshot metadata is generated from the stored files; a stored copy would only go stale.
		w.WriteHeader(http.StatusCreated)
		return
	}
	u, err := h.svc.Blobs.Ingest(r.Context(), bytes.NewReader(body), blob.Expect{Size: int64(len(body))})
	if err != nil {
		h.fail(w, err)
		return
	}
	if _, err := h.svc.Artifacts.Put(r.Context(), rp.ID, p, u, artifact.PutOptions{ContentType: "application/xml",
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r)}); err != nil {
		h.fail(w, err)
		return
	}
	w.WriteHeader(http.StatusCreated)
}

// deploy stores an uploaded file. Released files are immutable unless the repository allows overwrites, but
// uploading the same content again succeeds, so a retried deploy does not fail; snapshot files may be replaced.
func (h *handler) deploy(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	c, parsed := parseFile(p)
	if parsed {
		switch policy := rp.Local.VersionPolicy; {
		case policy == PolicyReleases && c.snapshot():
			h.fail(w, fmt.Errorf("%w: %s accepts release versions only, not %s", httpx.ErrBadRequest, rp.Name, c.Version))
			return
		case policy == PolicySnapshots && !c.snapshot():
			h.fail(w, fmt.Errorf("%w: %s accepts snapshot versions only, not %s", httpx.ErrBadRequest, rp.Name, c.Version))
			return
		}
	}
	// Only the non-unique snapshot name (lib-1.0-SNAPSHOT.jar) is replaced by design; a timestamped build is as
	// immutable as a release.
	overwrite := rp.Local.AllowOverwrite || (parsed && c.snapshot() && c.FileVersion == c.Version)
	exp := blob.Expect{Size: r.ContentLength, MaxSize: rp.Local.MaxUploadSize}
	if sum := r.Header.Get("X-Checksum-Sha256"); sum != "" {
		exp.Digest = "sha256:" + strings.ToLower(sum)
		if !blob.ValidDigest(exp.Digest) {
			h.fail(w, fmt.Errorf("%w: X-Checksum-Sha256 must be 64 hex characters", httpx.ErrBadRequest))
			return
		}
	}
	hs := newHashes()
	u, err := h.svc.Blobs.Ingest(r.Context(), io.TeeReader(r.Body, hs), exp)
	if err != nil {
		h.fail(w, err)
		return
	}
	sums := hs.sums()
	for name, want := range map[string]string{"X-Checksum-Sha1": sums.SHA1, "X-Checksum-Md5": sums.MD5} {
		if got := r.Header.Get(name); got != "" && !strings.EqualFold(got, want) {
			u.Discard(r.Context())
			h.fail(w, fmt.Errorf("%w: %s %s does not match the content (%s)", httpx.ErrBadRequest, name, got, want))
			return
		}
	}
	meta, err := json.Marshal(sums)
	if err != nil {
		u.Discard(r.Context())
		h.fail(w, err)
		return
	}
	opts := artifact.PutOptions{ContentType: contentType(p), Overwrite: overwrite, Metadata: meta,
		UploadedBy: h.svc.Auth.Actor(r)}
	if parsed {
		opts.Package = &artifact.Package{PURL: c.purl()}
	}
	digest := u.Digest
	a, err := h.svc.Artifacts.Put(r.Context(), rp.ID, p, u, opts)
	if errors.Is(err, artifact.ErrExists) {
		if old, gerr := h.svc.Artifacts.Get(r.Context(), rp.ID, p); gerr == nil && old.Digest == digest {
			w.WriteHeader(http.StatusCreated) // the same file again
			return
		}
		err = fmt.Errorf("%w: %s is already deployed and %s does not allow redeploying it", artifact.ErrExists,
			p, rp.Name)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if opts.Package != nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("artifact deployed", "repo", rp.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	w.WriteHeader(http.StatusCreated)
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Delete); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind != repo.Local {
		h.fail(w, fmt.Errorf("%w: delete from the local repository instead", httpx.ErrMethod))
		return
	}
	if err := h.svc.Artifacts.Delete(r.Context(), rp.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Log.Info("artifact deleted", "repo", rp.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}
