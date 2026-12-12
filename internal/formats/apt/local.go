// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"crypto/md5"  // #nosec G501 -- Packages files list MD5 sums for old apt versions; SHA-256 is what apt checks
	"crypto/sha1" // #nosec G505 -- as above
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"net/http"
	"slices"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func newMD5() hash.Hash  { return md5.New() }  // #nosec G401 -- see the import
func newSHA1() hash.Hash { return sha1.New() } // #nosec G401 -- see the import

// meta is what a stored package keeps as metadata: its control file, the distributions it is in, and the sums
// Packages files list besides SHA-256 (the artifact's digest).
type meta struct {
	Control paragraph `json:"control"`
	Dists   []string  `json:"dists"`
	MD5     string    `json:"md5"`
	SHA1    string    `json:"sha1"`
}

// poolPath is where a package goes in the pool: pool/<comp>/<prefix>/<source>/<package>_<version>_<arch>.deb,
// with the version's epoch left out of the file name as Debian does.
func poolPath(comp string, c paragraph) string {
	pkg, src := c.get("Package"), sourceOf(c)
	prefix := src[:1]
	if strings.HasPrefix(src, "lib") && len(src) > 3 {
		prefix = src[:4]
	}
	ver := c.get("Version")
	if _, v, ok := strings.Cut(ver, ":"); ok {
		ver = v
	}
	return "pool/" + comp + "/" + prefix + "/" + src + "/" + pkg + "_" + ver + "_" + c.get("Architecture") + ".deb"
}

// purlOf is a package's package URL: pkg:deb/<distribution>/<package>@<version>?arch=<arch>, with the
// distribution's release (distro=debian-12) when the repository holding it has one, and the source package
// (upstream=openssl) when it is not the package itself: Debian and Ubuntu advisories name source packages.
func purlOf(c paragraph, d repo.Distro) string {
	ns, q := "debian", map[string]string{"arch": c.get("Architecture")}
	if d.ID != "" {
		ns, q["distro"] = d.Namespace(), d.Qualifier()
	}
	if src := sourceOf(c); src != c.get("Package") {
		q["upstream"] = src
	}
	return packageurl.NewPackageURL("deb", ns, c.get("Package"), c.get("Version"), packageurl.QualifiersFromMap(q), "").ToString()
}

// sourceOf is the source package of a package: its Source field without the version ("openssl (3.0.11-1)"), or
// the package itself.
func sourceOf(c paragraph) string {
	src, _, _ := strings.Cut(strings.TrimSpace(c.get("Source")), " ")
	if !packageRE.MatchString(src) {
		return c.get("Package")
	}
	return src
}

// distroOf is the distribution release of the repository holding a package, if it is set.
func distroOf(rp *repo.Repository) repo.Distro {
	d, _ := rp.Distribution()
	return d
}

// upload stores a .deb in a distribution and component. The same package uploaded to another distribution is
// added to it; a different package at the same pool path is refused unless the repository allows overwrites.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dist, comp, file string) {
	ctx := r.Context()
	if !distRE.MatchString(dist) || !distRE.MatchString(comp) || !strings.HasSuffix(file, ".deb") {
		h.fail(w, fmt.Errorf("%w: upload to upload/<distribution>/<component>/<file>.deb", httpx.ErrNotFound))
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
	var md5Sum, sha1Sum []byte
	upl, err := h.svc.Blobs.Ingest(ctx, r.Body, blob.Expect{Size: -1, MaxSize: target.Local.MaxUploadSize,
		Checksums: []blob.Checksum{{Name: "md5", New: newMD5, Out: &md5Sum}, {Name: "sha1", New: newSHA1, Out: &sha1Sum}}})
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
	control, err := readDeb(rc)
	_ = rc.Close()
	if err == nil && (!packageRE.MatchString(control.get("Package")) || !versionRE.MatchString(control.get("Version")) ||
		!archRE.MatchString(control.get("Architecture"))) {
		err = errors.New("the control file needs a valid Package, Version and Architecture")
	}
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	p := poolPath(comp, control)
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	m := meta{Control: control, Dists: []string{dist}, MD5: hex.EncodeToString(md5Sum), SHA1: hex.EncodeToString(sha1Sum)}
	var a *artifact.Artifact
	err = h.svc.Lock(ctx, func() error {
		old, err := h.svc.Artifacts.Get(ctx, target.ID, p)
		switch {
		case err == nil && old.Digest == upl.Digest:
			var om meta
			if json.Unmarshal(old.Metadata, &om) == nil && !slices.Contains(om.Dists, dist) {
				om.Dists = append(om.Dists, dist) // the same package in another distribution
				b, err := json.Marshal(om)
				if err == nil {
					old, err = h.svc.Artifacts.SetMetadata(ctx, target.ID, p, old.Digest, b)
				}
				if err != nil {
					return err
				}
			}
			a = old
			return nil
		case err == nil && !target.Local.AllowOverwrite:
			return fmt.Errorf("%w: %s already exists with other content", artifact.ErrExists, p)
		case err == nil:
			var om meta
			if json.Unmarshal(old.Metadata, &om) == nil {
				for _, d := range om.Dists {
					if !slices.Contains(m.Dists, d) {
						m.Dists = append(m.Dists, d)
					}
				}
			}
		case !errors.Is(err, artifact.ErrNotFound):
			return err
		}
		b, err := json.Marshal(m)
		if err != nil {
			return err
		}
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/vnd.debian.binary-package",
			Overwrite: target.Local.AllowOverwrite, Metadata: b, Package: &artifact.Package{PURL: purlOf(control, distroOf(target))},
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
	h.svc.Log.Info("package uploaded", "repo", target.Name, "path", p, "dist", dist, "digest", a.Digest, "size", a.Size)
	h.svc.Audit.Audit(r, "artifact.upload", target.Name+"/"+p, true, map[string]any{"digest": a.Digest, "size": a.Size, "dist": dist})
	httpx.JSON(w, http.StatusCreated, map[string]string{"path": p})
}

// delete removes a package from the pool, and so from every distribution.
func (h *handler) delete(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	if artifact.ValidatePath(p) != nil || !strings.HasSuffix(p, ".deb") {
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

// resolve finds a pool file in rp: stored, cached, or (for a remote) fetched from the upstream. Through a virtual
// repository, a remote member never serves a package that a local member hosts (dependency confusion).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, p string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remotePool(ctx, rp, p)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			pkg, _, _, ok := splitDebName(p[strings.LastIndex(p, "/")+1:])
			if !ok && strings.HasSuffix(p, ".deb") {
				return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
			}
			if ok {
				hosted := map[string]bool{}
				if err := h.localNames(ctx, h.allMembers(ctx, rp), hosted, depth+1); err != nil {
					return nil, err
				}
				localOnly = hosted[pkg]
			}
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, p, depth+1, localOnly)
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

// download serves a pool file, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	if artifact.ValidatePath(p) != nil {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, p))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, p, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, p, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/octet-stream"
	if strings.HasSuffix(p, ".deb") {
		a.ContentType = "application/vnd.debian.binary-package"
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// deployTarget resolves where an upload goes: the repository itself if local, or a virtual repository's default
// deploy target.
func (h *handler) deployTarget(r *http.Request, rp *repo.Repository) (*repo.Repository, error) {
	if rp.Kind == repo.Virtual {
		if rp.Virtual.DefaultDeploy == "" {
			return nil, fmt.Errorf("%w: virtual repository %s has no default deploy target", httpx.ErrMethod, rp.Name)
		}
		target, err := h.svc.Repos.Get(r.Context(), rp.Virtual.DefaultDeploy)
		if err != nil {
			return nil, err
		}
		rp = target
	}
	if rp.Kind != repo.Local || rp.Format != Name {
		return nil, fmt.Errorf("%w: %s is a %s repository", httpx.ErrMethod, rp.Name, rp.Kind)
	}
	return rp, nil
}
