// SPDX-License-Identifier: Apache-2.0

package npm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"path"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// maxPackument bounds a packument read from storage or an upstream (some popular packages exceed 30 MB).
const maxPackument = 128 << 20

// packument is a package's registry document, before tarball URLs are pointed at the repository serving it.
type packument struct {
	Name     string
	DistTags map[string]string
	// Versions are the version documents (each version's package.json with dist).
	Versions map[string]json.RawMessage
	// Times maps versions, "created" and "modified" to RFC 3339 times.
	Times map[string]string
	// Top holds other top-level fields (description, readme, ...).
	Top map[string]json.RawMessage
}

func newPackument(name string) *packument {
	return &packument{Name: name, DistTags: map[string]string{}, Versions: map[string]json.RawMessage{},
		Times: map[string]string{}, Top: map[string]json.RawMessage{}}
}

// topFields are copied from the latest version into a local package's packument.
var topFields = []string{"description", "readme", "license", "homepage", "repository", "keywords", "author", "bugs",
	"maintainers"}

// packumentOf returns the packument of name in rp: built from stored tarballs, from the upstream's (remote), or
// merged from the members the caller may read (virtual).
func (h *handler) packumentOf(r *http.Request, rp *repo.Repository, name string, depth int) (*packument, error) {
	return h.packumentIn(r, rp, name, depth, false)
}

// packumentIn is packumentOf; localOnly leaves out remote repositories, for a package a local member of an
// enclosing virtual repository hosts.
func (h *handler) packumentIn(r *http.Request, rp *repo.Repository, name string, depth int, localOnly bool) (*packument, error) {
	switch rp.Kind {
	case repo.Local:
		return h.localPackument(r.Context(), rp, name)
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: package %s is hosted locally", artifact.ErrNotFound, name)
		}
		return h.remotePackument(r.Context(), rp, name)
	case repo.Virtual:
		members, localOnly, err := h.virtualMembers(r, rp, name, depth, localOnly)
		if err != nil {
			return nil, err
		}
		var merged *packument
		var firstErr error
		for _, member := range members {
			pk, err := h.packumentIn(r, member, name, depth+1, localOnly)
			if err != nil {
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			if merged == nil {
				merged = pk
				continue
			}
			// The first member to have a version or a tag wins.
			for v, doc := range pk.Versions {
				if _, ok := merged.Versions[v]; !ok {
					merged.Versions[v] = doc
					if t, ok := pk.Times[v]; ok {
						merged.Times[v] = t
					}
				}
			}
			for t, v := range pk.DistTags {
				if _, ok := merged.DistTags[t]; !ok {
					merged.DistTags[t] = v
				}
			}
		}
		if merged == nil {
			if firstErr != nil {
				return nil, firstErr
			}
			return nil, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name)
		}
		merged.fixTags()
		return merged, nil
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// virtualMembers returns the members of a virtual repository the caller may read for name, and whether only
// local repositories may serve it: when a local member hosts the package, versions of the same name from remote
// members are left out, so a public package cannot shadow or extend a private one (dependency confusion).
func (h *handler) virtualMembers(r *http.Request, rp *repo.Repository, name string, depth int, localOnly bool) ([]*repo.Repository, bool, error) {
	if depth >= maxVirtualDepth {
		return nil, false, fmt.Errorf("%w: virtual repositories nested too deeply", artifact.ErrNotFound)
	}
	var members []*repo.Repository
	for _, m := range rp.Virtual.Members {
		member, err := h.svc.Repos.Get(r.Context(), m)
		if err != nil || member.Format != Name || h.authorize(r, member, name, auth.Read) != nil {
			continue
		}
		members = append(members, member)
	}
	if !localOnly {
		hosted, err := h.hostedLocally(r, h.allMembers(r.Context(), rp), name, depth)
		if err != nil {
			return nil, false, err
		}
		localOnly = hosted
	}
	return members, localOnly, nil
}

// allMembers returns the npm members of a virtual repository, without regard to the caller's permissions.
func (h *handler) allMembers(ctx context.Context, rp *repo.Repository) []*repo.Repository {
	var out []*repo.Repository
	for _, name := range rp.Virtual.Members {
		if m, err := h.svc.Repos.Get(ctx, name); err == nil && m.Format == Name {
			out = append(out, m)
		}
	}
	return out
}

// hostedLocally reports whether a local repository among members (or their members) holds a version of name. It
// looks at every member, whatever the caller may read: it reveals nothing, and remote versions must stay hidden
// from callers who cannot see the local ones too.
func (h *handler) hostedLocally(r *http.Request, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.List(r.Context(), m.ID, name+"/-/", "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth+1 >= maxVirtualDepth {
				continue
			}
			if ok, err := h.hostedLocally(r, h.allMembers(r.Context(), m), name, depth+1); err != nil || ok {
				return ok, err
			}
		}
	}
	return false, nil
}

// localPackument builds a hosted package's packument from its tarballs and dist-tags.
func (h *handler) localPackument(ctx context.Context, rp *repo.Repository, name string) (*packument, error) {
	pk := newPackument(name)
	var created, modified time.Time
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, rp.ID, name+"/-/", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if !strings.HasSuffix(a.Path, ".tgz") || path.Dir(a.Path) != name+"/-" {
				continue
			}
			var doc struct {
				Version string `json:"version"`
			}
			if json.Unmarshal(a.Metadata, &doc) != nil || doc.Version == "" {
				continue
			}
			pk.Versions[doc.Version] = a.Metadata
			pk.Times[doc.Version] = a.CreatedAt.UTC().Format(time.RFC3339Nano)
			if created.IsZero() || a.CreatedAt.Before(created) {
				created = a.CreatedAt
			}
			if a.UpdatedAt.After(modified) {
				modified = a.UpdatedAt
			}
		}
		if len(page) < 1000 {
			break
		}
		after = page[len(page)-1].Path
	}
	if len(pk.Versions) == 0 {
		return nil, fmt.Errorf("%w: package %s", artifact.ErrNotFound, name)
	}
	pk.Times["created"] = created.UTC().Format(time.RFC3339Nano)
	pk.Times["modified"] = modified.UTC().Format(time.RFC3339Nano)
	tags, err := h.readDistTags(ctx, rp, name)
	if err != nil {
		return nil, err
	}
	pk.DistTags = tags
	pk.fixTags()
	if latest, ok := pk.Versions[pk.DistTags["latest"]]; ok {
		var doc map[string]json.RawMessage
		if json.Unmarshal(latest, &doc) == nil {
			for _, f := range topFields {
				if v, ok := doc[f]; ok {
					pk.Top[f] = v
				}
			}
		}
	}
	return pk, nil
}

// fixTags drops tags naming versions that are gone and makes sure "latest" names a version, the highest release
// if it has to choose.
func (pk *packument) fixTags() {
	for t, v := range pk.DistTags {
		if _, ok := pk.Versions[v]; !ok {
			delete(pk.DistTags, t)
		}
	}
	if _, ok := pk.DistTags["latest"]; ok || len(pk.Versions) == 0 {
		return
	}
	vs := pk.sortedVersions()
	best := vs[len(vs)-1]
	for i := len(vs) - 1; i >= 0; i-- {
		if !vuln.IsPrerelease("npm", vs[i]) {
			best = vs[i]
			break
		}
	}
	pk.DistTags["latest"] = best
}

// sortedVersions lists the versions in ascending semver order (unparseable ones first, by name).
func (pk *packument) sortedVersions() []string {
	vs := make([]string, 0, len(pk.Versions))
	for v := range pk.Versions {
		vs = append(vs, v)
	}
	slices.SortFunc(vs, func(a, b string) int {
		if c, ok := vuln.CompareVersions("npm", a, b); ok {
			return c
		}
		return strings.Compare(a, b)
	})
	return vs
}

// render produces the JSON document clients get, with every tarball URL pointing at base (the serving
// repository's registry URL).
func (pk *packument) render(base string) (map[string]any, error) {
	versions := make(map[string]json.RawMessage, len(pk.Versions))
	for v, doc := range pk.Versions {
		out, err := withTarball(doc, base+"/"+pk.Name+"/-/"+baseName(pk.Name)+"-"+v+".tgz")
		if err != nil {
			return nil, err
		}
		versions[v] = out
	}
	doc := map[string]any{}
	for k, v := range pk.Top {
		doc[k] = v
	}
	doc["_id"] = pk.Name
	doc["name"] = pk.Name
	doc["dist-tags"] = pk.DistTags
	doc["versions"] = versions
	doc["time"] = pk.Times
	doc["_rev"] = pk.rev()
	return doc, nil
}

// rev is the packument's revision: it changes when versions are published or unpublished, so a client writing
// back a document it read cannot remove a version published in between.
func (pk *packument) rev() string {
	h := sha256.New()
	for _, v := range pk.sortedVersions() {
		h.Write([]byte(v + "\x00"))
	}
	return "1-" + hex.EncodeToString(h.Sum(nil))[:32]
}

// withTarball returns a version document whose dist.tarball is url.
func withTarball(doc json.RawMessage, url string) (json.RawMessage, error) {
	var m map[string]json.RawMessage
	if err := json.Unmarshal(doc, &m); err != nil {
		return nil, err
	}
	if m == nil { // null (from an upstream packument): unmarshaling left the map nil
		return nil, fmt.Errorf("a version document is %s, not a JSON object", doc)
	}
	dist := map[string]json.RawMessage{}
	if raw, ok := m["dist"]; ok {
		_ = json.Unmarshal(raw, &dist)
	}
	if dist == nil { // "dist": null
		dist = map[string]json.RawMessage{}
	}
	u, _ := json.Marshal(url)
	dist["tarball"] = u
	d, err := json.Marshal(dist)
	if err != nil {
		return nil, err
	}
	m["dist"] = d
	return json.Marshal(m)
}

// registryURL is the registry base clients use for rp.
func (h *handler) registryURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/npm/" + rp.Name
}

func (h *handler) getPackument(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	if err := h.authorize(r, rp, name, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	pk, err := h.packumentOf(r, rp, name, 0)
	if err != nil {
		h.fail(w, err)
		return
	}
	doc, err := pk.render(h.registryURL(r, rp))
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, r, doc)
}

// getVersion serves one version, by version or dist-tag.
func (h *handler) getVersion(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, ref string) {
	if err := h.authorize(r, rp, name, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	pk, err := h.packumentOf(r, rp, name, 0)
	if err != nil {
		h.fail(w, err)
		return
	}
	v := ref
	if _, exact := pk.Versions[ref]; !exact {
		if t, ok := pk.DistTags[ref]; ok {
			v = t
		}
	}
	doc, ok := pk.Versions[v]
	if !ok {
		h.fail(w, fmt.Errorf("%w: version %s of %s", artifact.ErrNotFound, ref, name))
		return
	}
	out, err := withTarball(doc, h.registryURL(r, rp)+"/"+name+"/-/"+baseName(name)+"-"+v+".tgz")
	if err != nil {
		h.fail(w, err)
		return
	}
	writeJSON(w, r, out)
}

// readDistTags returns a local package's dist-tags.
func (h *handler) readDistTags(ctx context.Context, rp *repo.Repository, name string) (map[string]string, error) {
	tags := map[string]string{}
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, name+"/"+dirMeta+"/"+fileDistTags)
	if isNotFound(err) {
		return tags, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := h.readAll(ctx, a, 1<<20)
	if err != nil {
		return nil, err
	}
	return tags, json.Unmarshal(b, &tags)
}

func (h *handler) readAll(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	if a.Size > limit {
		return nil, fmt.Errorf("%s is too large (%d bytes)", a.Path, a.Size)
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(rc)
}
