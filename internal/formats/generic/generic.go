// SPDX-License-Identifier: Apache-2.0

// Package generic is the generic file format: any file at any path, with local, remote and virtual repositories.
//
//	GET|HEAD /generic/<repo>/<path>   download (remote: fetch from upstream once, then serve from cache)
//	PUT      /generic/<repo>/<path>   upload (local, or virtual with a default deploy target)
//	DELETE   /generic/<repo>/<path>   delete (local)
//
// Uploads may send X-Checksum-Sha256, X-Checksum-Sha1 and X-Checksum-Md5 (hex) to have the content verified before
// it is stored, and
// X-Stashyard-Package (a package URL) with optional X-Stashyard-Package-Licenses and X-Stashyard-Package-Published
// so the vulnerability gate checks downloads of the file.
package generic

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// Name is the format identifier.
const Name = "generic"

func init() {
	// Files uploaded with a package URL are content-scanned if they are source tarballs or zips.
	vuln.RegisterArchiveSuffixes(vuln.TarArchive, ".tar", ".tar.gz", ".tgz")
	vuln.RegisterArchiveSuffixes(vuln.ZipArchive, ".zip")
	// Uploads may be copied to export targets, and promotion copies the stored files, which is all a generic
	// file needs.
	repo.RegisterFeatures(Name, repo.FeatureExportTargets, repo.FeaturePromotion)
}

// maxVirtualDepth bounds nesting of virtual repositories inside virtual repositories (and breaks cycles).
const maxVirtualDepth = 5

// Format implements format.Format.
type Format struct{}

// Name implements format.Format.
func (Format) Name() string { return Name }

// Handler implements format.Format.
func (Format) Handler(svc *format.Services) http.Handler {
	h := &handler{svc: svc}
	mux := http.NewServeMux()
	mux.HandleFunc("GET /{repo}/{path...}", h.get)
	mux.HandleFunc("HEAD /{repo}/{path...}", h.get)
	mux.HandleFunc("PUT /{repo}/{path...}", h.put)
	mux.HandleFunc("DELETE /{repo}/{path...}", h.delete)
	return mux
}

type handler struct {
	svc *format.Services
}

// target loads the repository and checks the caller's permission and the path.
func (h *handler) target(r *http.Request, action auth.Action) (*repo.Repository, string, error) {
	rp, err := h.svc.Repos.Get(r.Context(), r.PathValue("repo"))
	if err != nil {
		return nil, "", err
	}
	if rp.Format != Name {
		return nil, "", fmt.Errorf("%w: %s", repo.ErrNotFound, rp.Name)
	}
	path := r.PathValue("path")
	if err := artifact.ValidatePath(path); err != nil {
		return nil, "", err
	}
	if err := h.svc.Auth.Authorize(r, rp, path, action); err != nil {
		return nil, "", err
	}
	return rp, path, nil
}

func (h *handler) get(w http.ResponseWriter, r *http.Request) {
	rp, path, err := h.target(r, auth.Read)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	a, err := h.resolve(r, rp, path, 0, false)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// resolve finds the artifact at path, fetching it from the upstream for remote repositories.
// Members of a virtual repository that the caller may not read are skipped, as if the file were not there. A path
// that a local member hosts is resolved from local members only (localOnly): remote repositories are skipped.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, path string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, path)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
		}
		return h.resolveRemote(ctx, rp, path)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			var err error
			if localOnly, err = h.hostedLocally(ctx, rp, path, depth); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, name := range rp.Virtual.Members {
			member, err := h.svc.Repos.Get(ctx, name)
			if err != nil {
				continue
			}
			if h.svc.Auth.Authorize(r, member, path, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, member, path, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, path)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// hostedLocally reports whether a local member of the virtual repository rp (or of a virtual member, nested) holds
// path. It looks at every member, whatever the caller may read, so that a caller who cannot read the local file does
// not get a remote's file at the same path instead; the cost is that such a caller sees the path as missing.
func (h *handler) hostedLocally(ctx context.Context, rp *repo.Repository, path string, depth int) (bool, error) {
	if depth >= maxVirtualDepth {
		return false, nil
	}
	for _, name := range rp.Virtual.Members {
		m, err := h.svc.Repos.Get(ctx, name)
		if err != nil {
			continue
		}
		switch m.Kind {
		case repo.Local:
			_, err := h.svc.Artifacts.Get(ctx, m.ID, path)
			if err == nil {
				return true, nil
			}
			if !errors.Is(err, artifact.ErrNotFound) {
				return false, err
			}
		case repo.Virtual:
			if ok, err := h.hostedLocally(ctx, m, path, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

func isNotFound(err error) bool {
	return errors.Is(err, artifact.ErrNotFound) || errors.Is(err, remote.ErrNotFound)
}

func (h *handler) resolveRemote(ctx context.Context, rp *repo.Repository, path string) (*artifact.Artifact, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, path)
	if err == nil || !errors.Is(err, artifact.ErrNotFound) {
		return a, err
	}
	cfg := rp.Remote
	if cfg.Offline {
		return nil, err
	}
	if (len(cfg.Include) > 0 && !pathmatch.Any(cfg.Include, path)) || pathmatch.Any(cfg.Exclude, path) {
		return nil, err
	}
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return nil, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	src := upstreamURL(cfg.URL, path)

	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		_, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, path)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil, err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, meta, err := h.svc.Fetcher.Download(ctx, up, src, blob.Expect{Size: -1})
		if err != nil {
			return err
		}
		_, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, path, u, artifact.PutOptions{ContentType: meta.ContentType, Overwrite: true})
		if err == nil {
			h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", path, "digest", u.Digest, "size", u.Size)
		}
		return err
	}
	if err := h.svc.Fetcher.Once(ctx, rp.Name+"\x00"+path, done, fetch); err != nil {
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, path)
}

// upstreamURL joins the base URL and an artifact path, escaping each segment.
func upstreamURL(base, path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.TrimSuffix(base, "/") + "/" + strings.Join(segs, "/")
}

func (h *handler) put(w http.ResponseWriter, r *http.Request) {
	rp, path, err := h.target(r, auth.Deploy)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			httpx.Error(w, h.svc.Log, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name))
			return
		}
		if rp, err = h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy); err != nil {
			httpx.Error(w, h.svc.Log, err)
			return
		}
		if err := h.svc.Auth.Authorize(r, rp, path, auth.Deploy); err != nil {
			httpx.Error(w, h.svc.Log, err)
			return
		}
	}
	if rp.Kind != repo.Local {
		httpx.Error(w, h.svc.Log, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind))
		return
	}
	exp := blob.Expect{Size: r.ContentLength, MaxSize: rp.Local.MaxUploadSize}
	sum := strings.ToLower(r.Header.Get("X-Checksum-Sha256"))
	if sum != "" && !blob.ValidDigest("sha256:"+sum) {
		httpx.Error(w, h.svc.Log, fmt.Errorf("%w: X-Checksum-Sha256 must be 64 hex characters", httpx.ErrBadRequest))
		return
	}
	if !rp.Local.CanOverwrite(path) && sum != "" {
		// Fail fast before reading the body when the checksum says the content differs: the same content again is
		// a retried upload, which succeeds.
		if old, err := h.svc.Artifacts.Get(r.Context(), rp.ID, path); err == nil && old.Digest != "sha256:"+sum {
			httpx.Error(w, h.svc.Log, fmt.Errorf("%w: %s", artifact.ErrExists, path))
			return
		}
	}
	pkg, err := packageFromHeaders(r.Header)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	u, err := h.svc.Blobs.Ingest(r.Context(), r.Body, exp)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	// Compared here rather than passed to Ingest, so the header's value never appears in errors or logs.
	if sum != "" && u.Digest != "sha256:"+sum {
		u.Discard(r.Context())
		httpx.Error(w, h.svc.Log, fmt.Errorf("%w: X-Checksum-Sha256 does not match the content (expected %s)",
			blob.ErrDigestMismatch, u.Digest))
		return
	}
	// X-Checksum-Sha1 and X-Checksum-Md5 too, as Artifactory clients send them (the JFrog CLI, ADR 0020).
	for name, want := range map[string]string{"X-Checksum-Sha1": u.SHA1, "X-Checksum-Md5": u.MD5} {
		if got := r.Header.Get(name); got != "" && !strings.EqualFold(strings.TrimSpace(got), want) {
			u.Discard(r.Context())
			httpx.Error(w, h.svc.Log, fmt.Errorf("%w: %s does not match the content (expected %s)",
				blob.ErrDigestMismatch, name, want))
			return
		}
	}
	digest := u.Digest
	a, err := h.svc.Artifacts.Put(r.Context(), rp.ID, path, u, artifact.PutOptions{
		ContentType: r.Header.Get("Content-Type"),
		Overwrite:   rp.Local.CanOverwrite(path),
		Package:     pkg,
		UploadedBy:  h.svc.Auth.Actor(r),
	})
	if errors.Is(err, artifact.ErrExists) {
		// The same content again (with another content type or uploader) is a retried upload: the stored file stays.
		if old, gerr := h.svc.Artifacts.Get(r.Context(), rp.ID, path); gerr == nil && old.Digest == digest {
			a, err = old, nil
		}
	}
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	if pkg != nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("artifact uploaded", "repo", rp.Name, "path", path, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+path, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, a)
}

func (h *handler) delete(w http.ResponseWriter, r *http.Request) {
	rp, path, err := h.target(r, auth.Delete)
	if err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	if rp.Kind != repo.Local {
		httpx.Error(w, h.svc.Log, fmt.Errorf("%w: delete from the local repository instead", httpx.ErrMethod))
		return
	}
	if err := h.svc.Artifacts.Delete(r.Context(), rp.ID, path); err != nil {
		httpx.Error(w, h.svc.Log, err)
		return
	}
	h.svc.Log.Info("artifact deleted", "repo", rp.Name, "path", path)
	h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+path, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// Package headers let a generic upload declare what package version the file is, so the vulnerability gate can
// check it: X-Stashyard-Package is a package URL with a version (pkg:npm/lodash@4.17.21), and the optional
// X-Stashyard-Package-Licenses (comma-separated SPDX ids) and X-Stashyard-Package-Published (RFC 3339) feed the
// license and minimum-age rules.
const (
	headerPackage   = "X-Stashyard-Package"
	headerLicenses  = "X-Stashyard-Package-Licenses"
	headerPublished = "X-Stashyard-Package-Published"
)

func packageFromHeaders(h http.Header) (*artifact.Package, error) {
	raw, lic, pub := h.Get(headerPackage), h.Get(headerLicenses), h.Get(headerPublished)
	if raw == "" && lic == "" && pub == "" {
		return nil, nil
	}
	pkg := &artifact.Package{}
	if raw != "" {
		// Only coordinates the gate can check are accepted, so nothing is stored that would be served unchecked.
		p, err := vuln.ParsePURL(raw)
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %w (expected a package URL with a version, e.g. pkg:npm/lodash@4.17.21)",
				httpx.ErrBadRequest, headerPackage, err)
		}
		pkg.PURL = p.PURL
	}
	for l := range strings.SplitSeq(lic, ",") {
		if l = strings.TrimSpace(l); l != "" {
			if len(l) > 64 || strings.ContainsAny(l, " \t\r\n") {
				return nil, fmt.Errorf("%w: %s: %q is not an SPDX license id", httpx.ErrBadRequest, headerLicenses, l)
			}
			pkg.Licenses = append(pkg.Licenses, l)
		}
	}
	if pub != "" {
		t, err := time.Parse(time.RFC3339, pub)
		if err != nil {
			return nil, fmt.Errorf("%w: %s must be an RFC 3339 time", httpx.ErrBadRequest, headerPublished)
		}
		pkg.PublishedAt = &t
	}
	return pkg, nil
}
