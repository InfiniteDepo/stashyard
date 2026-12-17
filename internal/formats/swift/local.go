// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"path"
	"regexp"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

const (
	maxManifest = 1 << 20
	maxMetadata = 1 << 20
)

// manifestRE is a manifest's file name: Package.swift, or an alternative for a Swift version.
var manifestRE = regexp.MustCompile(`^Package(@swift-[0-9]+(?:\.[0-9]+){0,2})?\.swift$`)

// meta is a stored archive's metadata: the release metadata it was published with and its manifests.
type meta struct {
	Metadata  json.RawMessage   `json:"metadata,omitempty"`
	Manifests map[string]string `json:"manifests"`
}

// publish stores a release: the multipart parts source-archive (a zip with Package.swift at its root, or in its
// single top-level directory) and, optionally, metadata (JSON). A release is immutable unless
// local.allowOverwrite: the same archive again succeeds, another is refused with 409.
func (h *handler) publish(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) {
	ctx := r.Context()
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to publish", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	ap := archivePath(p, version)
	for _, dst := range []*repo.Repository{rp, target} {
		for _, x := range []string{"", ap} {
			if err := h.svc.Auth.Authorize(r, dst, x, auth.Deploy); err != nil {
				h.fail(w, err)
				return
			}
		}
	}
	mr, err := r.MultipartReader()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: expected a multipart upload with a source-archive part", httpx.ErrBadRequest))
		return
	}
	var upl *blob.Upload
	var metadata json.RawMessage
	defer func() {
		if upl != nil {
			upl.Discard(ctx)
		}
	}()
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
			return
		}
		switch part.FormName() {
		case "source-archive":
			if upl != nil {
				h.fail(w, fmt.Errorf("%w: more than one source-archive", httpx.ErrBadRequest))
				return
			}
			if upl, err = h.svc.Blobs.Ingest(ctx, part, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize}); err != nil {
				h.fail(w, err)
				return
			}
		case "metadata":
			b, err := io.ReadAll(io.LimitReader(part, maxMetadata+1))
			if err != nil || len(b) > maxMetadata || !json.Valid(b) {
				h.fail(w, fmt.Errorf("%w: metadata must be a JSON document of at most 1 MiB", httpx.ErrBadRequest))
				return
			}
			metadata = b
		case "source-archive-signature", "metadata-signature":
			h.fail(w, fmt.Errorf("%w: signed releases are not supported", httpx.ErrBadRequest))
			return
		}
		_ = part.Close()
	}
	if upl == nil {
		h.fail(w, fmt.Errorf("%w: the upload has no source-archive part", httpx.ErrBadRequest))
		return
	}
	manifests, err := uploadManifests(ctx, upl)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	b, err := json.Marshal(meta{Metadata: metadata, Manifests: manifests})
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, ap)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same archive again: a retried publish
			return nil
		case err == nil && !target.Local.CanOverwrite(ap):
			return fmt.Errorf("%w: %s %s is already published with other content", artifact.ErrExists, p.id(), version)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, ap, upl, artifact.PutOptions{ContentType: "application/zip",
			Overwrite: target.Local.CanOverwrite(ap), Metadata: b, Package: &artifact.Package{PURL: purlOf(p, version, metadata)},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, ap)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", ap, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+ap, true, map[string]any{"digest": a.Digest, "size": a.Size})
	w.Header().Set("Location", h.baseURL(r, rp)+"/"+p.path()+"/"+version)
	w.WriteHeader(http.StatusCreated)
}

// uploadManifests reads the manifests of an ingested zip, from a temporary copy (zip needs random access).
func uploadManifests(ctx context.Context, upl *blob.Upload) (map[string]string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	tmp, err := os.CreateTemp("", "stashyard-swift-*.zip")
	if err != nil {
		return nil, err
	}
	defer func() { _ = tmp.Close(); _ = os.Remove(tmp.Name()) }()
	n, err := io.Copy(tmp, rc)
	if err != nil {
		return nil, err
	}
	return readManifests(tmp, n)
}

const (
	// maxManifests caps the manifests read of an archive, and maxManifestBytes their size together.
	maxManifests     = 64
	maxManifestBytes = 4 << 20
)

// readManifests returns the manifests of a source archive. As SwiftPM strips exactly one top-level directory, every
// entry must be in one (as swift package archive-source and GitHub's archives make them), with Package.swift
// directly in it. The manifests are capped in number and size together, and a name given twice is refused.
func readManifests(r io.ReaderAt, size int64) (map[string]string, error) {
	zr, err := unpack.OpenZip(r, size, unpack.MaxEntries)
	if errors.Is(err, unpack.ErrTooLarge) {
		return nil, err
	}
	if err != nil {
		return nil, errors.New("the source archive is not a zip")
	}
	top := ""
	for _, f := range zr.File {
		first, _, nested := strings.Cut(strings.TrimPrefix(f.Name, "./"), "/")
		if !nested || first == "" || first == "." || first == ".." || (top != "" && first != top) {
			return nil, errors.New("the source archive's entries are not all in one top-level directory " +
				"(build it with swift package archive-source)")
		}
		top = first
	}
	out := map[string]string{}
	total := 0
	for _, f := range zr.File {
		name := strings.TrimPrefix(strings.TrimPrefix(f.Name, "./"), top+"/")
		if path.Dir(name) != "." || !manifestRE.MatchString(name) || f.FileInfo().IsDir() {
			continue
		}
		if _, dup := out[name]; dup {
			return nil, fmt.Errorf("the source archive has %s more than once", name)
		}
		if len(out) == maxManifests {
			return nil, fmt.Errorf("the source archive has more than %d manifests", maxManifests)
		}
		if f.UncompressedSize64 > maxManifest {
			return nil, fmt.Errorf("%s is too large", name)
		}
		rc, err := f.Open()
		if err != nil {
			return nil, err
		}
		b, err := io.ReadAll(io.LimitReader(rc, maxManifest+1))
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
		if len(b) > maxManifest {
			return nil, fmt.Errorf("%s is too large", name)
		}
		if total += len(b); total > maxManifestBytes {
			return nil, fmt.Errorf("the source archive's manifests are larger than %d MiB together", maxManifestBytes>>20)
		}
		out[name] = string(b)
	}
	if _, ok := out["Package.swift"]; !ok {
		return nil, fmt.Errorf("the source archive has no Package.swift in its top-level directory %s", top)
	}
	return out, nil
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) {
	ctx := r.Context()
	ap := archivePath(p, version)
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, ap, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	if err := h.svc.Artifacts.Delete(ctx, target.ID, ap); err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+ap, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// hosts reports whether a local repository among members (or nested in virtual members) holds any release of a
// package, whatever the caller may read: remote releases of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, p pkg, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, p.path()+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), p, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// deployTarget resolves where a publish goes: the repository itself if local, or a virtual repository's default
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local swift repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
