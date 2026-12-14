// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// purlOf is a package's package URL: pkg:rpm/[<distribution>/]<name>@<version>-<release>?arch=<arch>
// [&epoch=<epoch>], with the distribution's namespace and release (distro=rocky-linux-9) when the repository holding
// it has one, and the source package (upstream=openssl) when it is not the package itself and has the same version
// and release: Rocky Linux advisories name source packages in older records.
func purlOf(name, epoch, version, release, arch, sourceRPM string, d repo.Distro) string {
	q := packageurl.Qualifiers{}
	if arch != "" {
		q = append(q, packageurl.Qualifier{Key: "arch", Value: arch})
	}
	if d.ID != "" {
		q = append(q, packageurl.Qualifier{Key: "distro", Value: d.Qualifier()})
	}
	if epoch != "" && epoch != "0" {
		q = append(q, packageurl.Qualifier{Key: "epoch", Value: epoch})
	}
	// Only a source of the same version and release: the epoch of a source RPM is not in its file name, and a
	// subpackage with a version of its own (perl-Carp from perl) cannot be compared with the source's advisories.
	if src, sv, sr, _, ok := splitFile(sourceRPM); ok && src != name && sv == version && sr == release {
		q = append(q, packageurl.Qualifier{Key: "upstream", Value: src})
	}
	v := version
	if release != "" {
		v += "-" + release
	}
	return packageurl.NewPackageURL("rpm", d.Namespace(), name, v, q, "").ToString()
}

// distroOf is the distribution release of the repository holding a package, if it is set.
func distroOf(rp *repo.Repository) repo.Distro {
	d, _ := rp.Distribution()
	return d
}

// place derives the package URL of a stored package again from its header when it does not fit the repository
// holding it (format.PURLStale): stored before the repository's distribution was set, or fetched without a
// primary.xml listing it (its file name has no epoch). When the repository has a distribution and the header cannot
// be read, it refuses a package that
// cannot be checked rather than serve it unchecked, when strict (the gate blocks downloads through the repository
// asked for); otherwise it is served with the package URL it has.
func (h *handler) place(ctx context.Context, rp *repo.Repository, a *artifact.Artifact, strict bool) (*artifact.Artifact, error) {
	d, hasDist := rp.Distribution()
	if !strings.HasSuffix(a.Path, ".rpm") || !format.PURLStale(a.PURL, d.Qualifier()) {
		return a, nil
	}
	if known, ok := h.svc.KnownPURL(a, d.Qualifier()); ok {
		return known, nil // a replica's artifact, whose package URL was derived before and is not recorded
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err == nil {
		var m *pkgMeta
		m, err = readPackage(rc)
		_ = rc.Close()
		if err == nil {
			return h.svc.SetPURL(ctx, a, purlOf(m.Name, m.Epoch, m.Version, m.Release, m.Arch, m.SourceRPM, d)), nil
		}
	}
	if hasDist && strict {
		return nil, fmt.Errorf("%s cannot be checked for vulnerabilities: reading its header: %v", a.Path, err) //nolint:errorlint // reported, not matched
	}
	return a, nil
}

// upload stores a package in a directory, named by its header (<name>-<version>-<release>.<arch>.rpm). The same
// package again succeeds; another one with the same name is refused unless the repository allows overwrites.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir string) {
	ctx := r.Context()
	if !validDir(dir) {
		h.fail(w, fmt.Errorf("%w: upload to [<dir>/]<file>.rpm (directory segments of letters, digits, ., _, + and -; not repodata)", httpx.ErrNotFound))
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
	rc, err := upl.Open(ctx)
	if err != nil {
		h.fail(w, err)
		return
	}
	m, err := readPackage(rc)
	_ = rc.Close()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := join(dir, m.fileName())
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	b, err := json.Marshal(m)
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
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/x-rpm",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b,
			Package:    &artifact.Package{PURL: purlOf(m.Name, m.Epoch, m.Version, m.Release, m.Arch, m.SourceRPM, distroOf(target))},
			UploadedBy: h.svc.Auth.Actor(r)})
		return err
	}, Name, "upload", target.Name, p)
	if err != nil {
		h.fail(w, err)
		return
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size})
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

// delete removes a package.
func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	if !packagePath(p) {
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
	h.svc.Log.Info("package deleted", "repo", target.Name, "path", p)
	h.svc.Audit.Audit(r, "artifact.delete", target.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}

// packagePath reports whether p can be a package's path: a valid path, not in the metadata folders.
func packagePath(p string) bool {
	if artifact.ValidatePath(p) != nil || strings.HasPrefix(p, dirMeta+"/") {
		return false
	}
	for _, s := range strings.Split(p, "/") {
		if s == repodataDir {
			return false
		}
	}
	return true
}

// localNames adds the names the packages of local repositories among the members (or nested in virtual members)
// have or provide, whatever the caller may read: remote packages of those names, or providing them, stay hidden
// (dependency confusion), also from callers who cannot see the local ones.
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
					if !strings.HasSuffix(a.Path, ".rpm") || !packagePath(a.Path) {
						continue
					}
					var pm pkgMeta
					if json.Unmarshal(a.Metadata, &pm) == nil && pm.Name != "" {
						for _, n := range pm.hostedNames() {
							hosted[n] = true
						}
					} else if n, _, _, _, ok := splitFile(a.Path[strings.LastIndex(a.Path, "/")+1:]); ok {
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

// resolve finds a package in rp: stored, cached, or (for a remote) fetched from the upstream. Through a virtual
// repository, a remote member never serves a package whose name a local member hosts (dependency confusion).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, p string, depth int, localOnly, strict bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
		if err != nil {
			return nil, err
		}
		return h.place(ctx, rp, a, strict)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		a, err := h.remotePackage(ctx, rp, p)
		if err != nil {
			return nil, err
		}
		return h.place(ctx, rp, a, strict)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			name, _, _, _, ok := splitFile(p[strings.LastIndex(p, "/")+1:])
			if !ok {
				return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
			}
			hosted := map[string]bool{}
			if err := h.localNames(ctx, h.allMembers(ctx, rp), hosted, depth+1); err != nil {
				return nil, err
			}
			localOnly = hosted[name]
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, p, depth+1, localOnly, strict)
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
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	if !packagePath(p) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, p, 0, false, h.svc.RefuseUnchecked(rp))
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/x-rpm"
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
			return nil, fmt.Errorf("%w: the default deploy target %s is not a local RPM repository", httpx.ErrMethod, t.Name)
		}
		return t, nil
	}
	return nil, fmt.Errorf("%w: remote repositories do not accept uploads", httpx.ErrMethod)
}
