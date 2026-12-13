// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"context"
	"crypto/md5" // #nosec G501 -- repodata records carry an MD5, which older clients check
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// meta is a stored package's metadata: its repodata record.
type meta struct {
	Record map[string]any `json:"record"`
}

// purlOf is a package's package URL.
func purlOf(name, version, build, subdir, ext string) string {
	q := packageurl.Qualifiers{{Key: "build", Value: build}, {Key: "subdir", Value: subdir},
		{Key: "type", Value: strings.TrimPrefix(ext, ".")}}
	return packageurl.NewPackageURL("conda", "", name, version, q, "").ToString()
}

func (h *handler) authorizeRead(r *http.Request, rp *repo.Repository) error {
	return h.svc.Auth.Authorize(r, rp, "", auth.Read)
}

// upload stores a package in the subdir its info/index.json names, as <name>-<version>-<build>.<ext>. The same
// package again succeeds; another one with the same name is refused unless the repository allows overwrites.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, subdir string) {
	ctx := r.Context()
	file := r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
	ext := extOf(file)
	if subdir != "" && !subdirRE.MatchString(subdir) {
		h.fail(w, fmt.Errorf("%w: upload to [<subdir>/]<file>.tar.bz2 or .conda", httpx.ErrNotFound))
		return
	}
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to upload", auth.ErrUnauthenticated)) // before reading the body
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, "", auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	rec, idx, md5sum, err := readUpload(ctx, upl, ext)
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	if subdir != "" && subdir != idx.Subdir {
		h.fail(w, fmt.Errorf("%w: the package is for %s, not %s", httpx.ErrBadRequest, idx.Subdir, subdir))
		return
	}
	p := idx.Subdir + "/" + idx.Name + "-" + idx.Version + "-" + idx.Build + ext
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	rec["md5"], rec["sha256"], rec["size"] = md5sum, strings.TrimPrefix(upl.Digest, "sha256:"), upl.Size
	b, err := json.Marshal(meta{Record: rec})
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		r := r.WithContext(ctx) // requests made under the lock carry its fence
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			a = old // the same package again: a retried upload
			return nil
		case err == nil && !target.Local.CanOverwrite(p):
			return fmt.Errorf("%w: %s already exists with other content", artifact.ErrExists, p)
		case err != nil && !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/octet-stream",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b,
			Package:    &artifact.Package{PURL: purlOf(idx.Name, idx.Version, idx.Build, idx.Subdir, ext)},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	h.forgetHosted()
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

// readUpload reads an uploaded package's info/index.json and its MD5.
func readUpload(ctx context.Context, upl *blob.Upload, ext string) (map[string]any, *indexJSON, string, error) {
	rc, err := upl.Open(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	rec, idx, err := readIndexJSON(rc, ext)
	_ = rc.Close()
	if err != nil {
		return nil, nil, "", err
	}
	rc, err = upl.Open(ctx)
	if err != nil {
		return nil, nil, "", err
	}
	defer func() { _ = rc.Close() }()
	hs := md5.New() // #nosec G401 -- see the import
	if _, err := io.Copy(hs, rc); err != nil {
		return nil, nil, "", err
	}
	return rec, idx, hex.EncodeToString(hs.Sum(nil)), nil
}

// delete removes a package.
func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, subdir, file string) {
	p := subdir + "/" + file
	if !subdirRE.MatchString(subdir) || artifact.ValidatePath(p) != nil {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	target, err := h.deployTarget(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Delete); err != nil {
			h.fail(w, err)
			return
		}
	}
	if err := h.svc.Artifacts.Delete(r.Context(), target.ID, p); err != nil {
		h.fail(w, err)
		return
	}
	h.forgetHosted()
	h.svc.Log.Info("package deleted", "repo", target.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// localNames adds the names of the packages local repositories among the members (or nested in virtual members)
// host, whatever the caller may read: remote packages of those names stay hidden (dependency confusion), also
// from callers who cannot see the local ones.
func (h *handler) localNames(ctx context.Context, members []*repo.Repository, hosted map[string]bool, depth int) error {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			after := ""
			for {
				page, err := h.svc.Artifacts.List(ctx, m.ID, "", after, 1000)
				if err != nil {
					return err
				}
				for _, a := range page {
					if n, _, _, _, ok := splitFile(a.Path[strings.LastIndex(a.Path, "/")+1:]); ok {
						hosted[n] = true
					}
				}
				if len(page) < 1000 {
					break
				}
				after = page[len(page)-1].Path
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if err := h.localNames(ctx, h.allMembers(ctx, m), hosted, depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// hostedTTL is how long a virtual repository's hosted names are kept; uploads and deletes on this node drop them
// at once.
const hostedTTL = 10 * time.Second

type hostedSet struct {
	names   map[string]bool
	expires time.Time
}

// hostedNames returns the names local members of a virtual repository host (see localNames), kept for a few
// seconds so downloads and index requests do not each list every local package.
func (h *handler) hostedNames(ctx context.Context, rp *repo.Repository) (map[string]bool, error) {
	h.mu.Lock()
	e, ok := h.hosted[rp.ID]
	h.mu.Unlock()
	if ok && time.Now().Before(e.expires) {
		return e.names, nil
	}
	v, err, _ := h.building.Do(fmt.Sprintf("hosted\x00%d", rp.ID), func() (any, error) {
		names := map[string]bool{}
		if err := h.localNames(ctx, h.allMembers(ctx, rp), names, 1); err != nil {
			return nil, err
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		if len(h.hosted) > 1024 {
			clear(h.hosted)
		}
		h.hosted[rp.ID] = hostedSet{names: names, expires: time.Now().Add(hostedTTL)}
		return names, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(map[string]bool), nil
}

// forgetHosted drops the kept hosted names after a change to a local repository.
func (h *handler) forgetHosted() {
	h.mu.Lock()
	clear(h.hosted)
	h.mu.Unlock()
}

// resolve finds a package in rp: stored, cached, or (for a remote) fetched from the upstream. Through a virtual
// repository, a remote member never serves a package whose name a local member hosts (dependency confusion).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, subdir, file string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := subdir + "/" + file
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remotePackage(ctx, rp, subdir, file)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			name, _, _, _, ok := splitFile(file)
			if !ok {
				return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
			}
			hosted, err := h.hostedNames(ctx, rp)
			if err != nil {
				return nil, err
			}
			localOnly = hosted[name]
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, subdir, file, depth+1, localOnly)
			if err == nil {
				return a, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a package, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, subdir, file string) {
	p := subdir + "/" + file
	if !subdirRE.MatchString(subdir) || artifact.ValidatePath(p) != nil {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, subdir, file, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local conda repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
