// SPDX-License-Identifier: Apache-2.0

package hex

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// meta is a stored tarball's metadata: what the registry lists for its release besides the outer checksum (the
// tarball's own SHA-256).
type meta struct {
	Inner        string       `json:"innerChecksum"`
	Dependencies []Dependency `json:"dependencies,omitempty"`
	Retired      *Retirement  `json:"retired,omitempty"`
	// Description, Licenses and Links are the package's, as this release gives them.
	Description string            `json:"description,omitempty"`
	Licenses    []string          `json:"licenses,omitempty"`
	Links       map[string]string `json:"links,omitempty"`
}

// sortReleases orders releases lowest first, as the registry lists them.
func sortReleases(rs []Release) {
	slices.SortStableFunc(rs, func(a, b Release) int {
		c, _ := vuln.SemVer(a.Version, b.Version)
		return c
	})
}

// localRelease is the release a stored tarball is.
func localRelease(a *artifact.Artifact, version string) Release {
	var m meta
	_ = json.Unmarshal(a.Metadata, &m)
	inner, _ := hex.DecodeString(m.Inner)
	outer, _ := hex.DecodeString(strings.TrimPrefix(a.Digest, "sha256:"))
	return Release{Version: version, InnerChecksum: inner, OuterChecksum: outer, Dependencies: m.Dependencies,
		Retired: m.Retired, Published: a.CreatedAt.Unix()}
}

// readableFn returns whether the caller may read a release's tarball in every repository of chain.
func (h *handler) readableFn(r *http.Request, chain []*repo.Repository) func(name, version string) bool {
	return func(name, version string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, tarballPath(name, version), auth.Read) != nil {
				return false
			}
		}
		return true
	}
}

// chainOf extends the chain of repositories whose path permissions apply, with rp unless the caller reads all of it.
func (h *handler) chainOf(r *http.Request, rp *repo.Repository, chain []*repo.Repository) []*repo.Repository {
	if h.readsEverything(r, rp) {
		return chain
	}
	return append(slices.Clip(chain), rp)
}

// releases gathers a package's releases in rp that the caller may read. Through a virtual repository a version is
// listed once, local members first; remote releases of a package a local member hosts are left out, whatever the
// caller may read (dependency confusion).
func (h *handler) releases(r *http.Request, rp *repo.Repository, name string, depth int, chain []*repo.Repository, localOnly bool) ([]Release, error) {
	ctx := r.Context()
	chain = h.chainOf(r, rp, chain)
	readable := h.readableFn(r, chain)
	var out []Release
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, name+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			n, v, ok := parseTarball(strings.TrimPrefix(a.Path, name+"/"))
			if ok && n == name && readable(name, v) {
				out = append(out, localRelease(a, v))
			}
		}
	case repo.Remote:
		if localOnly {
			return nil, nil
		}
		// Called from a virtual repository (depth > 0), which signs what it builds: only verified releases.
		p, err := h.remotePackage(ctx, rp, name, depth > 0)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, rel := range p.Releases {
			if versionRE.MatchString(rel.Version) && readable(name, rel.Version) {
				out = append(out, rel)
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		seen := map[string]bool{}
		for _, local := range []bool{true, false} {
			for _, m := range h.allMembers(ctx, rp) {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
					continue
				}
				rs, err := h.releases(r, m, name, depth+1, chain, localOnly)
				if err != nil {
					return nil, err
				}
				for _, rel := range rs {
					if !seen[rel.Version] {
						seen[rel.Version] = true
						out = append(out, rel)
					}
				}
			}
		}
	}
	return out, nil
}

// hosts reports whether a local repository among members (or nested in virtual members) holds any release of a
// package, whatever the caller may read: remote releases of it then stay hidden (dependency confusion).
func (h *handler) hosts(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(ctx, m.ID, name+"/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.hosts(ctx, h.allMembers(ctx, m), name, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}

// hostedNames returns every package a local repository among members (or nested) holds, whatever the caller may
// read.
func (h *handler) hostedNames(ctx context.Context, members []*repo.Repository, depth int, out map[string]bool) error {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.listAll(ctx, m.ID, "")
			if err != nil {
				return err
			}
			for _, a := range page {
				if n, _, ok := strings.Cut(a.Path, "/"); ok && nameRE.MatchString(n) {
					out[n] = true
				}
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if err := h.hostedNames(ctx, h.allMembers(ctx, m), depth+1, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// listed is a package as /names and /versions list it.
type listed struct {
	versions []string
	retired  map[string]bool
	updated  int64
}

func (l *listed) add(version string, retired bool, updated int64) {
	if slices.Contains(l.versions, version) {
		return
	}
	l.versions = append(l.versions, version)
	if retired {
		if l.retired == nil {
			l.retired = map[string]bool{}
		}
		l.retired[version] = true
	}
	l.updated = max(l.updated, updated)
}

// catalog gathers every package in rp with the versions the caller may read; hidden are packages whose remote
// versions a local repository of an enclosing virtual repository overrides.
func (h *handler) catalog(r *http.Request, rp *repo.Repository, depth int, chain []*repo.Repository, hidden map[string]bool, out map[string]*listed) error {
	ctx := r.Context()
	chain = h.chainOf(r, rp, chain)
	readable := h.readableFn(r, chain)
	entry := func(n string) *listed {
		if out[n] == nil {
			out[n] = &listed{}
		}
		return out[n]
	}
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, "")
		if err != nil {
			return err
		}
		for _, a := range page {
			dir, file, ok := strings.Cut(a.Path, "/")
			n, v, isTarball := parseTarball(file)
			if !ok || !isTarball || n != dir || !readable(n, v) {
				continue
			}
			var m meta
			_ = json.Unmarshal(a.Metadata, &m)
			entry(n).add(v, m.Retired != nil, a.UpdatedAt.Unix())
		}
	case repo.Remote:
		vs, err := h.remoteVersions(ctx, rp, depth > 0)
		if isNotFound(err) {
			return nil
		}
		if err != nil {
			return err
		}
		for _, p := range vs.Packages {
			if hidden[p.Name] || !nameRE.MatchString(p.Name) || !allowed(rp.Remote, p.Name) {
				continue
			}
			for i, v := range p.Versions {
				if versionRE.MatchString(v) && readable(p.Name, v) {
					entry(p.Name).add(v, slices.Contains(p.Retired, int32(i)), 0) //nolint:gosec // G115: a small index
				}
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil
		}
		hid := map[string]bool{}
		for n := range hidden {
			hid[n] = true
		}
		if err := h.hostedNames(ctx, h.allMembers(ctx, rp), depth+1, hid); err != nil {
			return err
		}
		for _, local := range []bool{true, false} {
			for _, m := range h.allMembers(ctx, rp) {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, "", auth.Read) != nil {
					continue
				}
				if err := h.catalog(r, m, depth+1, chain, hid, out); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// listing serves /names or /versions: a remote's from the upstream, as it signed them; any other repository's
// built from what the caller may read in it, signed with the repository's key.
func (h *handler) listing(w http.ResponseWriter, r *http.Request, rp *repo.Repository, which string) {
	ctx := r.Context()
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	if rp.Kind == repo.Remote {
		if !h.readsEverything(r, rp) {
			h.fail(w, r, fmt.Errorf("%w: the upstream's signed %s cannot leave out the packages you may not read; "+
				"read it through a virtual repository", auth.ErrForbidden, which))
			return
		}
		d, err := h.remoteDoc(ctx, rp, which, docSigned)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		serveRemote(w, r, d)
		return
	}
	all := map[string]*listed{}
	if err := h.catalog(r, rp, 0, nil, nil, all); err != nil {
		h.fail(w, r, err)
		return
	}
	names := make([]string, 0, len(all))
	for n := range all {
		names = append(names, n)
	}
	slices.Sort(names)
	var payload []byte
	if which == "names" {
		msg := &Names{Repository: signedName(rp)}
		for _, n := range names {
			msg.Packages = append(msg.Packages, NamedPackage{Name: n, Updated: all[n].updated})
		}
		payload = msg.Encode()
	} else {
		msg := &Versions{Repository: signedName(rp)}
		for _, n := range names {
			l := all[n]
			slices.SortStableFunc(l.versions, func(a, b string) int { c, _ := vuln.SemVer(a, b); return c })
			p := VersionedPackage{Name: n, Versions: l.versions}
			for i, v := range l.versions {
				if l.retired[v] {
					p.Retired = append(p.Retired, int32(i)) //nolint:gosec // G115: a small index
				}
			}
			msg.Packages = append(msg.Packages, p)
		}
		payload = msg.Encode()
	}
	b, err := h.signResource(ctx, rp, payload)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	serveDoc(w, r, b, "application/octet-stream")
}

// packageResource serves /packages/<name>: a remote's from the upstream as it signed it, any other repository's
// built from the releases the caller may read, signed with the repository's key.
func (h *handler) packageResource(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	ctx := r.Context()
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	if rp.Kind == repo.Remote {
		p, err := h.remotePackage(ctx, rp, name, false) // served as the upstream signed it
		if err != nil {
			h.fail(w, r, err)
			return
		}
		readable := h.readableFn(r, h.chainOf(r, rp, nil))
		some, every := false, true
		for _, rel := range p.Releases {
			ok := readable(name, rel.Version)
			some, every = some || ok, every && ok
		}
		switch {
		case !some:
			h.fail(w, r, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name))
			return
		case !every:
			h.fail(w, r, fmt.Errorf("%w: the upstream's signed package %s cannot leave out the releases you may not read; "+
				"read it through a virtual repository", auth.ErrForbidden, name))
			return
		}
		d, err := h.remoteDoc(ctx, rp, "packages/"+name, docSigned)
		if err != nil {
			h.fail(w, r, err)
			return
		}
		serveRemote(w, r, d)
		return
	}
	rs, err := h.releases(r, rp, name, 0, nil, false)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	if len(rs) == 0 {
		h.fail(w, r, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name))
		return
	}
	sortReleases(rs)
	b, err := h.signResource(ctx, rp, (&Package{Name: name, Repository: signedName(rp), Releases: rs}).Encode())
	if err != nil {
		h.fail(w, r, err)
		return
	}
	serveDoc(w, r, b, "application/octet-stream")
}

// serveRemote serves an upstream document as the upstream served it, with its freshness header.
func serveRemote(w http.ResponseWriter, r *http.Request, d *doc) {
	if d.freshness != "" {
		w.Header().Set(freshnessHeader, d.freshness)
	}
	serveDoc(w, r, d.body, "application/octet-stream")
}

// keyList serves a remote's upstream key list (keys/intermediate or keys/signing), which clients that hold the
// upstream's root keys (mix, for hex.pm) fetch from a mirror. Clients send no credentials with it (hex_core fetches
// key lists without the repository key), so it needs no read permission: a key list holds only public keys, signed
// with the upstream's root keys, which the client checks, and it is fetched from the upstream without the remote's
// credentials. If the upstream refuses that, a caller that may read the repository gets the key list fetched with
// the remote's credentials, which is cached apart and served to no one else. Other repositories have no key lists.
func (h *handler) keyList(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	ctx := r.Context()
	readErr := h.svc.Auth.Authorize(r, rp, "", auth.Read)
	if rp.Kind != repo.Remote {
		if readErr == nil {
			readErr = fmt.Errorf("%w: only a remote repository passes its upstream's key lists through", artifact.ErrNotFound)
		}
		h.fail(w, r, readErr)
		return
	}
	which := "keys/" + name
	d, err := h.remoteDoc(ctx, rp, which, docKeyList)
	if errors.Is(err, remote.ErrAuth) && readErr == nil && (rp.Remote.Username != "" || rp.Remote.SealedPassword() != "") {
		d, err = h.remoteDoc(ctx, rp, which, docKeyListAuth)
	}
	if err != nil {
		h.fail(w, r, err)
		return
	}
	serveRemote(w, r, d)
}

// resolve finds a release's tarball in rp: stored, cached, or (for a remote) fetched. Through a virtual repository,
// a remote member never serves a package a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := tarballPath(name, version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
		}
		return h.remoteTarball(ctx, rp, name, version, depth > 0)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), name, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, local := range []bool{true, false} {
			for _, m := range h.allMembers(ctx, rp) {
				if (m.Kind == repo.Remote) == local || h.svc.Auth.Authorize(r, m, p, auth.Read) != nil {
					continue
				}
				a, err := h.resolve(r, m, name, version, depth+1, localOnly)
				if err == nil {
					return a, nil
				}
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a tarball, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, version string) {
	if err := h.svc.Auth.Authorize(r, rp, tarballPath(name, version), auth.Read); err != nil {
		h.fail(w, r, err)
		return
	}
	a, err := h.resolve(r, rp, name, version, 0, false)
	if err != nil {
		h.fail(w, r, err)
		return
	}
	a.ContentType = "application/octet-stream"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time, without the format's
// own files.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if !strings.HasPrefix(a.Path, dirMeta+"/") {
				out = append(out, a)
			}
		}
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}
