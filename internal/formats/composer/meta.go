// SPDX-License-Identifier: Apache-2.0

package composer

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"slices"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func (h *handler) repoURL(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + rp.Name
}

// root serves packages.json: where package metadata is (metadata-url) and the security advisories API. A local
// repository also lists the packages it holds (available-packages), so Composer asks it for no others.
func (h *handler) root(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	base := h.repoURL(r, rp)
	doc := map[string]any{
		"packages":     []any{},
		"metadata-url": base + "/p2/%package%.json",
		"security-advisories": map[string]any{
			"metadata": false,
			"api-url":  base + "/api/security-advisories/",
		},
	}
	if rp.Kind == repo.Local {
		names := []string{}
		after := ""
		for {
			page, err := h.svc.Artifacts.List(ctx, rp.ID, "", after, 1000)
			if err != nil {
				h.fail(w, err)
				return
			}
			for _, a := range page {
				i := strings.LastIndex(a.Path, "/")
				if i < 0 || strings.HasPrefix(a.Path, dirMeta+"/") || !strings.HasSuffix(a.Path, ".zip") {
					continue
				}
				n := a.Path[:i]
				if !nameRE.MatchString(n) || (len(names) > 0 && names[len(names)-1] == n) {
					continue
				}
				if h.readsEverything(r, rp) || h.svc.Auth.Authorize(r, rp, a.Path, auth.Read) == nil {
					names = append(names, n)
				}
			}
			if len(page) < 1000 {
				break
			}
			after = page[len(page)-1].Path
		}
		doc["available-packages"] = slices.Compact(names)
	}
	serveJSON(w, r, doc)
}

// metadata serves p2/<vendor>/<name>.json (tagged versions) or <name>~dev.json (development versions), with
// archive URLs pointing at this repository.
func (h *handler) metadata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string, dev bool) {
	if !nameRE.MatchString(name) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, name))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	vs, err := h.collect(r, rp, name, dev, 0, nil, h.repoURL(r, rp), false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(vs) == 0 {
		h.fail(w, fmt.Errorf("%w: package %s", httpx.ErrNotFound, name))
		return
	}
	serveJSON(w, r, map[string]any{"packages": map[string]any{name: vs}})
}

// collect returns rp's versions of a package (tagged, or dev) the caller may read, with archive URLs below base.
// chain holds the repositories above rp that filter by path. Through a virtual repository, locals come first and
// a version is listed once; remote versions of a package a local member hosts are left out, whatever the caller
// may read.
func (h *handler) collect(r *http.Request, rp *repo.Repository, name string, dev bool, depth int, chain []*repo.Repository, base string, localOnly bool) ([]map[string]json.RawMessage, error) {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
	}
	readable := func(p string) bool {
		for _, x := range chain {
			if h.svc.Auth.Authorize(r, x, p, auth.Read) != nil {
				return false
			}
		}
		return true
	}
	var out []map[string]json.RawMessage
	switch rp.Kind {
	case repo.Local:
		page, err := h.listAll(ctx, rp.ID, name+"/")
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			key, ok := strings.CutSuffix(strings.TrimPrefix(a.Path, name+"/"), ".zip")
			var m meta
			if !ok || strings.Contains(key, "/") || json.Unmarshal(a.Metadata, &m) != nil || m.Package == nil ||
				isDev(str(m.Package, "version")) != dev || !readable(a.Path) {
				continue
			}
			v := make(map[string]json.RawMessage, len(m.Package)+1)
			for k, x := range m.Package {
				v[k] = x
			}
			v["dist"], _ = json.Marshal(dist{Type: "zip", URL: base + "/dists/" + a.Path, Shasum: m.Shasum})
			delete(v, "source")
			out = append(out, v)
		}
	case repo.Remote:
		if localOnly {
			return nil, nil // a virtual repository above hosts the package locally
		}
		vs, err := h.remoteVersions(ctx, rp, name, dev)
		if err != nil {
			return nil, err
		}
		for _, v := range vs {
			d, _ := distOf(v)
			key := distKey(str(v, "version"), d)
			if !readable(name + "/" + key + ".zip") {
				continue
			}
			c := make(map[string]json.RawMessage, len(v))
			for k, x := range v {
				c[k] = x
			}
			c["dist"], _ = json.Marshal(dist{Type: "zip", URL: base + "/dists/" + name + "/" + key + ".zip",
				Reference: d.Reference, Shasum: d.Shasum})
			// Archives only: Composer never falls back to a VCS checkout past the repository.
			delete(c, "source")
			delete(c, "transport-options")
			out = append(out, c)
		}
	case repo.Virtual:
		members, err := h.members(r, rp, depth)
		if err != nil {
			return nil, err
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
			for _, m := range members {
				if (m.Kind == repo.Remote) == local {
					continue
				}
				vs, err := h.collect(r, m, name, dev, depth+1, chain, base, localOnly)
				if err != nil {
					return nil, err
				}
				for _, v := range vs {
					if ver := str(v, "version"); !seen[ver] {
						seen[ver] = true
						out = append(out, v)
					}
				}
			}
		}
	}
	return out, nil
}

// serveJSON writes a JSON document with an ETag, answering a matching If-None-Match with 304.
func serveJSON(w http.ResponseWriter, r *http.Request, doc any) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(doc); err != nil {
		http.Error(w, httpx.Message(w, slog.Default(), http.StatusInternalServerError, err), http.StatusInternalServerError)
		return
	}
	s := sha256.Sum256(b.Bytes())
	tag := `"` + hex.EncodeToString(s[:16]) + `"`
	w.Header().Set("ETag", tag)
	w.Header().Set("Cache-Control", "no-cache")
	if r.Header.Get("If-None-Match") == tag {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	if r.Method != http.MethodHead {
		_, _ = w.Write(b.Bytes())
	}
}

// listAll returns every artifact in repoID whose path starts with prefix, a page at a time.
func (h *handler) listAll(ctx context.Context, repoID int64, prefix string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, repoID, prefix, after, 1000)
		if err != nil {
			return nil, err
		}
		out = append(out, page...)
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}
