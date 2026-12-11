// SPDX-License-Identifier: Apache-2.0

package swift

import (
	"context"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// toolsVersionRE finds a manifest's swift-tools-version.
var toolsVersionRE = regexp.MustCompile(`^//\s*swift-tools-version\s*:\s*([0-9]+(?:\.[0-9]+){0,2})`)

func writeJSON(w http.ResponseWriter, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("X-Content-Type-Options", "nosniff")
	_ = jsonEncode(w, v)
}

// versions returns the releases of a package in rp the caller may read. Through a virtual repository, remote
// releases of a package a local member (at any depth) hosts are left out, whatever the caller may read.
func (h *handler) versions(r *http.Request, rp *repo.Repository, p pkg, depth int, chain []*repo.Repository, localOnly bool) (map[string]bool, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	out := map[string]bool{}
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, p.path()+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			v, ok := strings.CutSuffix(strings.TrimPrefix(a.Path, p.path()+"/"), ".zip")
			if ok && versionRE.MatchString(v) && h.readable(r, chain, a.Path) {
				out[v] = true
			}
		}
	case repo.Remote:
		if localOnly {
			return out, nil
		}
		vs, err := h.remoteVersions(ctx, rp, p)
		if err != nil {
			return nil, err
		}
		for v := range vs {
			if h.readable(r, chain, archivePath(p, v)) {
				out[v] = true
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return out, nil
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), p, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		for _, m := range h.allMembers(ctx, rp) {
			got, err := h.versions(r, m, p, depth+1, chain, localOnly)
			if err != nil {
				return nil, err
			}
			for v := range got {
				out[v] = true
			}
		}
	}
	return out, nil
}

// resolve finds a release's archive in rp: stored, cached, or (for a remote) fetched. Through a virtual repository,
// a remote member never serves a package a local member hosts.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, p pkg, version string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	ap := archivePath(p, version)
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, ap)
	case repo.Remote:
		if localOnly {
			break
		}
		return h.remoteArchive(ctx, rp, p, version)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		if !localOnly {
			hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), p, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = hosted
		}
		var firstErr error
		for _, m := range h.allMembers(ctx, rp) {
			if (localOnly && m.Kind == repo.Remote) || h.svc.Auth.Authorize(r, m, ap, auth.Read) != nil {
				continue
			}
			a, err := h.resolve(r, m, p, version, depth+1, localOnly)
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
	}
	return nil, fmt.Errorf("%w: %s %s", artifact.ErrNotFound, p.id(), version)
}

// release resolves a release for one of the read endpoints: the caller may read it, and its archive is at hand.
func (h *handler) releaseArchive(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) (*artifact.Artifact, *meta, bool) {
	if err := h.svc.Auth.Authorize(r, rp, archivePath(p, version), auth.Read); err != nil {
		h.fail(w, err)
		return nil, nil, false
	}
	a, err := h.resolve(r, rp, p, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return nil, nil, false
	}
	var m meta
	if json.Unmarshal(a.Metadata, &m) != nil || m.Manifests == nil {
		h.fail(w, fmt.Errorf("%w: %s %s has no manifest", artifact.ErrNotFound, p.id(), version))
		return nil, nil, false
	}
	return a, &m, true
}

// releases lists a package's releases, newest first in the Link header's latest-version.
func (h *handler) releases(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	vs, err := h.versions(r, rp, p, 0, nil, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(vs) == 0 {
		h.fail(w, fmt.Errorf("%w: package %s", artifact.ErrNotFound, p.id()))
		return
	}
	base := h.baseURL(r, rp) + "/" + p.path()
	list := make([]string, 0, len(vs))
	rels := map[string]map[string]string{}
	for v := range vs {
		list = append(list, v)
		rels[v] = map[string]string{"url": base + "/" + v}
	}
	sort.Slice(list, func(i, j int) bool {
		c, ok := vuln.CompareVersions("SwiftURL", list[i], list[j])
		return ok && c > 0
	})
	w.Header().Set("Link", "<"+base+"/"+list[0]+`>; rel="latest-version"`)
	writeJSON(w, map[string]any{"releases": rels})
}

// release serves a release's metadata: its source archive with the checksum SwiftPM verifies (and records in
// Package.resolved), and the metadata it was published with.
func (h *handler) release(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) {
	a, m, ok := h.releaseArchive(w, r, rp, p, version)
	if !ok {
		return
	}
	metadata := m.Metadata
	if len(metadata) == 0 {
		metadata = json.RawMessage(`{}`)
	}
	writeJSON(w, map[string]any{
		"id":      p.id(),
		"version": version,
		"resources": []resource{{Name: "source-archive", Type: "application/zip",
			Checksum: strings.TrimPrefix(a.Digest, "sha256:")}},
		"metadata":    metadata,
		"publishedAt": a.CreatedAt.UTC().Format(time.RFC3339),
	})
}

// manifest serves a release's Package.swift, or with ?swift-version= the alternative manifest for that Swift
// version (a redirect to Package.swift when there is none). Package.swift lists the alternatives in its Link header.
func (h *handler) manifest(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) {
	_, m, ok := h.releaseArchive(w, r, rp, p, version)
	if !ok {
		return
	}
	self := h.baseURL(r, rp) + "/" + p.path() + "/" + version + "/Package.swift"
	file := "Package.swift"
	if sv := r.URL.Query().Get("swift-version"); sv != "" {
		alt := "Package@swift-" + sv + ".swift"
		if _, ok := m.Manifests[alt]; !ok || !manifestRE.MatchString(alt) {
			http.Redirect(w, r, self, http.StatusSeeOther) //nolint:gosec // G710: to this server's own manifest URL
			return
		}
		file = alt
	} else {
		var links []string
		names := make([]string, 0, len(m.Manifests))
		for n := range m.Manifests {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			sv, ok := strings.CutSuffix(strings.TrimPrefix(n, "Package@swift-"), ".swift")
			if n == "Package.swift" || !ok {
				continue
			}
			l := "<" + self + "?swift-version=" + sv + `>; rel="alternate"; filename="` + n + `"`
			if t := toolsVersionRE.FindStringSubmatch(m.Manifests[n]); t != nil {
				l += `; swift-tools-version="` + t[1] + `"`
			}
			links = append(links, l)
		}
		if len(links) > 0 {
			w.Header().Set("Link", strings.Join(links, ", "))
		}
	}
	w.Header().Set("Content-Type", "text/x-swift")
	w.Header().Set("Content-Disposition", `attachment; filename="`+file+`"`)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	if r.Method != http.MethodHead {
		_, _ = w.Write([]byte(m.Manifests[file])) //nolint:gosec // G705: text/x-swift, served as an attachment, never sniffed.
	}
}

// download serves a release's source archive, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p pkg, version string) {
	if err := h.svc.Auth.Authorize(r, rp, archivePath(p, version), auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, p, version, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if sum, err := hex.DecodeString(strings.TrimPrefix(a.Digest, "sha256:")); err == nil {
		w.Header().Set("Digest", "sha-256="+base64.StdEncoding.EncodeToString(sum))
	}
	w.Header().Set("Content-Disposition", `attachment; filename="`+p.name+"-"+version+`.zip"`)
	a.ContentType = "application/zip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// normalizeRepoURL reduces a source repository URL to compare it: no scheme, user or ".git", lowercase.
func normalizeRepoURL(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if rest, ok := strings.CutPrefix(s, "git@"); ok {
		s = strings.Replace(rest, ":", "/", 1)
	}
	if _, rest, ok := strings.Cut(s, "://"); ok {
		s = rest
	}
	if _, rest, ok := strings.Cut(s, "@"); ok && !strings.Contains(s[:strings.Index(s, "@")], "/") {
		s = rest
	}
	return strings.TrimSuffix(strings.TrimSuffix(s, "/"), ".git")
}

// identifiers answers which packages come from a source repository (SwiftPM asks to use a registry in place of
// a git dependency).
func (h *handler) identifiers(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	repoURL := r.URL.Query().Get("url")
	if repoURL == "" {
		h.fail(w, fmt.Errorf("%w: give the repository's url", httpx.ErrBadRequest))
		return
	}
	found, err := h.collectIdentifiers(r, rp, repoURL, 0, nil, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(found) == 0 {
		h.fail(w, fmt.Errorf("%w: no package comes from %s", artifact.ErrNotFound, repoURL))
		return
	}
	writeJSON(w, map[string][]string{"identifiers": found})
}

// collectIdentifiers finds the packages in rp that come from a source repository, those the caller may read.
// Through a virtual repository, remote members are not asked when a local member (at any depth) has a package from
// the source repository, whatever the caller may read, and a remote's package that a local member hosts is left
// out (dependency confusion).
func (h *handler) collectIdentifiers(r *http.Request, rp *repo.Repository, repoURL string, depth int, chain []*repo.Repository, localOnly bool) ([]string, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	var out []string
	add := func(p pkg) {
		if id := p.id(); !slices.Contains(out, id) && h.readable(r, chain, p.path()+"/") {
			out = append(out, id)
		}
	}
	switch rp.Kind {
	case repo.Local:
		ps, err := h.localIdentifiers(ctx, rp, repoURL)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			add(p)
		}
	case repo.Remote:
		if localOnly {
			return nil, nil
		}
		ps, err := h.remoteIdentifiers(ctx, rp, repoURL)
		if err != nil {
			return nil, err
		}
		for _, p := range ps {
			add(p)
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		members := h.allMembers(ctx, rp)
		if !localOnly {
			answered, err := h.localAnswers(ctx, members, repoURL, depth+1)
			if err != nil {
				return nil, err
			}
			localOnly = answered
		}
		for _, m := range members {
			got, err := h.collectIdentifiers(r, m, repoURL, depth+1, chain, localOnly)
			if err != nil {
				return nil, err
			}
			for _, id := range got {
				if slices.Contains(out, id) {
					continue
				}
				if m.Kind != repo.Local {
					// A remote's package (possibly through a nested virtual repository) that a local member hosts.
					p, ok := parseID(id)
					if !ok {
						continue
					}
					hosted, err := h.hosts(ctx, members, p, depth+1)
					if err != nil {
						return nil, err
					}
					if hosted && !h.hostedBy(ctx, m, p, depth+1) {
						continue
					}
				}
				out = append(out, id)
			}
		}
	}
	return out, nil
}

// hostedBy reports whether m itself (a virtual repository's local members) hosts p: its identity is then local.
func (h *handler) hostedBy(ctx context.Context, m *repo.Repository, p pkg, depth int) bool {
	if m.Kind != repo.Virtual {
		return false
	}
	ok, err := h.hosts(ctx, h.allMembers(ctx, m), p, depth+1)
	return err == nil && ok
}

// localIdentifiers returns the packages of a local repository whose releases list the source repository.
func (h *handler) localIdentifiers(ctx context.Context, rp *repo.Repository, repoURL string) ([]pkg, error) {
	want := normalizeRepoURL(repoURL)
	items, err := h.listAll(ctx, rp.ID, "")
	if err != nil {
		return nil, err
	}
	var out []pkg
	for _, a := range items {
		parts := strings.Split(a.Path, "/")
		var m struct {
			Metadata struct {
				RepositoryURLs []string `json:"repositoryURLs"`
			} `json:"metadata"`
		}
		if len(parts) != 3 || json.Unmarshal(a.Metadata, &m) != nil {
			continue
		}
		for _, u := range m.Metadata.RepositoryURLs {
			if p, ok := parsePkg(parts[0], parts[1]); ok && normalizeRepoURL(u) == want && !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// localAnswers reports whether a local repository among members (or nested in virtual members) has a package from
// the source repository, whatever the caller may read.
func (h *handler) localAnswers(ctx context.Context, members []*repo.Repository, repoURL string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			ps, err := h.localIdentifiers(ctx, m, repoURL)
			if err != nil || len(ps) > 0 {
				return len(ps) > 0, err
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if ok, err := h.localAnswers(ctx, h.allMembers(ctx, m), repoURL, depth+1); err != nil || ok {
					return ok, err
				}
			}
		}
	}
	return false, nil
}
