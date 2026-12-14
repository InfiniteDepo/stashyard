// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"

	"github.com/package-url/packageurl-go"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// meta is what a stored package keeps as metadata: its index entry.
type meta struct {
	Entry entry `json:"entry"`
}

// purlOf is a package's package URL: pkg:apk/alpine/<name>@<version>?arch=<arch>, with the Alpine release
// (distro=alpine-3.18) and the origin package (upstream=openssl) when it is not the package itself: Alpine
// advisories name origin packages. The release is the repository's distribution, or else the branch the package
// is under (v3.18/main/x86_64/...); without either the vulnerability gate cannot place the package.
func purlOf(name, version, arch, origin string, rp *repo.Repository, p string) string {
	q := map[string]string{}
	if arch != "" {
		q["arch"] = arch
	}
	if d, ok := distroOf(rp, p); ok {
		q["distro"] = d.Qualifier()
	}
	if origin != "" && origin != name && nameRE.MatchString(origin) {
		q["upstream"] = origin
	}
	return packageurl.NewPackageURL("apk", "alpine", name, version, packageurl.QualifiersFromMap(q), "").ToString()
}

// branchRE matches a release branch (v3.18), the first segment of a package's path.
var branchRE = regexp.MustCompile(`^v\d+\.\d+$`)

// distroOf is the Alpine release of a package at path p in repository rp: the repository's distribution, or else
// the release branch the path starts with, or a remote's URL ends with (https://mirror.example.org/alpine/v3.18);
// not edge, which has no advisories of its own.
func distroOf(rp *repo.Repository, p string) (repo.Distro, bool) {
	if d, ok := rp.Distribution(); ok {
		return d, true
	}
	branch, _, _ := strings.Cut(p, "/")
	if !branchRE.MatchString(branch) && rp.Remote != nil {
		if u, err := url.Parse(rp.Remote.URL); err == nil {
			branch = path.Base(u.Path)
		}
	}
	if branchRE.MatchString(branch) {
		return repo.Distro{ID: "alpine", Release: branch}, true
	}
	return repo.Distro{}, false
}

// place derives the package URL of a stored package again from its .PKGINFO when it does not fit the repository
// holding it (format.PURLStale): stored before the repository's distribution was set, or fetched without an index
// listing it. When the package has a release and its .PKGINFO cannot be read, it refuses a package that
// cannot be checked rather than serve it unchecked, when strict (the gate blocks downloads through the repository
// asked for); otherwise it is served with the package URL it has.
func (h *handler) place(ctx context.Context, rp *repo.Repository, a *artifact.Artifact, strict bool) (*artifact.Artifact, error) {
	d, placed := distroOf(rp, a.Path)
	if !strings.HasSuffix(a.Path, ".apk") || !format.PURLStale(a.PURL, d.Qualifier()) {
		return a, nil
	}
	if known, ok := h.svc.KnownPURL(a, d.Qualifier()); ok {
		return known, nil // a replica's artifact, whose package URL was derived before and is not recorded
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err == nil {
		var info *pkgInfo
		info, err = readPackage(rc)
		_ = rc.Close()
		if err == nil && nameRE.MatchString(info.get("pkgname")) && versionRE.MatchString(info.get("pkgver")) {
			return h.svc.SetPURL(ctx, a, purlOf(info.get("pkgname"), info.get("pkgver"), info.get("arch"),
				info.get("origin"), rp, a.Path)), nil
		}
	}
	if placed && strict {
		return nil, fmt.Errorf("%s cannot be checked for vulnerabilities: reading its .PKGINFO: %v", a.Path, err) //nolint:errorlint // reported, not matched
	}
	return a, nil
}

// upload stores a package in a branch and component, under its architecture (noarch packages under "noarch").
// A different package at the same path is refused unless the repository allows overwrites.
func (h *handler) upload(w http.ResponseWriter, r *http.Request, rp *repo.Repository, branch, comp string) {
	ctx := r.Context()
	if !segRE.MatchString(branch) || !segRE.MatchString(comp) {
		h.fail(w, fmt.Errorf("%w: upload to <branch>/<component>/<file>.apk", httpx.ErrNotFound))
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
	info, err := readPackage(rc)
	_ = rc.Close()
	if err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	if dh := info.get("datahash"); dh != "" && !strings.EqualFold(dh, info.dataHash) {
		h.fail(w, fmt.Errorf("%w: the data section does not match the datahash in .PKGINFO", httpx.ErrBadRequest))
		return
	}
	name, version, arch := info.get("pkgname"), info.get("pkgver"), info.get("arch")
	p := branch + "/" + comp + "/" + arch + "/" + fileName(name, version)
	for _, dst := range []*repo.Repository{rp, target} {
		if err := h.svc.Auth.Authorize(r, dst, p, auth.Deploy); err != nil {
			h.fail(w, err)
			return
		}
	}
	b, err := json.Marshal(meta{Entry: indexEntry(info, upl.Size)})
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
		a, err = h.svc.Artifacts.Put(ctx, target.ID, p, upl, artifact.PutOptions{ContentType: "application/vnd.apk",
			Overwrite: target.Local.CanOverwrite(p), Metadata: b, Package: &artifact.Package{PURL: purlOf(name, version, arch, info.get("origin"), target, p)},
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
	if artifact.ValidatePath(p) != nil || strings.HasPrefix(p, dirMeta+"/") {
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

// noarchPath is where a noarch package requested under an architecture is stored.
func noarchPath(p string) (string, bool) {
	segs := strings.Split(p, "/")
	if len(segs) != 4 || segs[2] == "noarch" {
		return "", false
	}
	segs[2] = "noarch"
	return strings.Join(segs, "/"), true
}

// localNames adds the names the packages of local repositories among the members (or nested in virtual members)
// have or provide (so:, cmd:, pc: and other provides included), whatever the caller may read: remote packages of
// those names, or providing them, stay hidden (dependency confusion), also from callers who cannot see the local
// ones.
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
					if strings.HasPrefix(a.Path, dirMeta+"/") {
						continue
					}
					if n, _, ok := splitFile(a.Path[strings.LastIndex(a.Path, "/")+1:]); ok {
						hosted[n] = true
					}
					var m meta
					if json.Unmarshal(a.Metadata, &m) == nil {
						for _, n := range hostedNames(m.Entry) {
							hosted[n] = true
						}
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
		if np, ok := noarchPath(p); errors.Is(err, artifact.ErrNotFound) && ok {
			if err := h.svc.Auth.Authorize(r, rp, np, auth.Read); err != nil {
				return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
			}
			a, err = h.svc.Artifacts.Get(ctx, rp.ID, np)
		}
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
			name, _, ok := splitFile(p[strings.LastIndex(p, "/")+1:])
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
	if artifact.ValidatePath(p) != nil || strings.HasPrefix(p, dirMeta+"/") {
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
	if a.Path != p { // a noarch package requested under an architecture: its own path must be readable too
		if err := h.svc.Auth.Authorize(r, rp, a.Path, auth.Read); err != nil {
			h.fail(w, err)
			return
		}
	}
	a.ContentType = "application/octet-stream"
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
