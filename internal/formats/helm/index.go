// SPDX-License-Identifier: Apache-2.0

package helm

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// entry is a chart version in an index, and whether it comes from a local repository.
type entry struct {
	fields map[string]any
	local  bool
}

func (e entry) version() string { v, _ := e.fields["version"].(string); return v }

// withURL returns a copy of an index entry whose URL is this repository's, relative to the index. The URL names
// the chart's folder, so it cannot be read as another chart's version (see splitFile).
func withURL(fields map[string]any, name, version string) map[string]any {
	out := maps.Clone(fields)
	out["urls"] = []string{"charts/" + chartPath(name, version)}
	return out
}

// entries returns rp's chart versions the caller may read, by chart name. Through a virtual repository, remote
// versions of a chart a local member hosts are left out (dependency confusion), and the first member to have a
// version serves it.
func (h *handler) entries(r *http.Request, rp *repo.Repository, depth int) (map[string][]entry, error) {
	ctx := r.Context()
	out := map[string][]entry{}
	switch rp.Kind {
	case repo.Local:
		after := ""
		for {
			page, err := h.svc.Artifacts.List(ctx, rp.ID, "", after, 1000)
			if err != nil {
				return nil, err
			}
			for _, a := range page {
				name, file, ok := strings.Cut(a.Path, "/")
				if !ok || !strings.HasPrefix(file, name+"-") || !strings.HasSuffix(file, ".tgz") || strings.Contains(file, "/") {
					continue
				}
				var fields map[string]any
				if json.Unmarshal(a.Metadata, &fields) != nil || fields["name"] != name {
					continue
				}
				v, _ := fields["version"].(string)
				out[name] = append(out[name], entry{fields: withURL(fields, name, v), local: true})
			}
			if len(page) < 1000 {
				break
			}
			after = page[len(page)-1].Path
		}
	case repo.Remote:
		idx, err := h.upstreamIndex(ctx, rp)
		if err != nil {
			return nil, err
		}
		for name, vs := range idx.entries {
			if !allowed(rp.Remote, name) {
				continue
			}
			for _, fields := range vs {
				out[name] = append(out[name], entry{fields: withURL(fields, name, fields["version"].(string))})
			}
		}
	case repo.Virtual:
		members, err := h.members(r, rp, "", depth)
		if err != nil {
			return nil, err
		}
		hosted := map[string]bool{}
		if err := h.localNames(ctx, h.allMembers(ctx, rp), hosted, depth+1); err != nil {
			return nil, err
		}
		seen := map[string]bool{}
		for _, m := range members {
			mes, err := h.entries(r, m, depth+1)
			if err != nil {
				if isNotFound(err) {
					continue
				}
				return nil, err
			}
			for name, es := range mes {
				for _, e := range es {
					key := name + "\x00" + e.version()
					if seen[key] || (!e.local && hosted[name]) {
						continue
					}
					seen[key] = true
					out[name] = append(out[name], e)
				}
			}
		}
	default:
		return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
	}
	if !h.readsEverything(r, rp) {
		for name := range out {
			if h.authorize(r, rp, name, auth.Read) != nil {
				delete(out, name)
			}
		}
	}
	return out, nil
}

// index serves the repository's index.yaml, generated from what it stores or proxies. Entries' URLs point here.
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	es, err := h.entries(r, rp, 0)
	if err != nil {
		h.fail(w, err)
		return
	}
	doc := map[string][]map[string]any{}
	for name, vs := range es {
		slices.SortStableFunc(vs, func(a, b entry) int { return compareVersions(b.version(), a.version()) }) // newest first
		for _, e := range vs {
			doc[name] = append(doc[name], e.fields)
		}
	}
	b, err := yaml.Marshal(map[string]any{"apiVersion": "v1", "entries": doc})
	if err != nil {
		h.fail(w, err)
		return
	}
	sum := sha256.Sum256(b)
	etag := `"` + hex.EncodeToString(sum[:16]) + `"`
	hd := w.Header()
	hd.Set("ETag", etag)
	hd.Set("Cache-Control", "private, max-age=0, must-revalidate")
	hd.Set("X-Content-Type-Options", "nosniff")
	for t := range strings.SplitSeq(r.Header.Get("If-None-Match"), ",") {
		if strings.TrimPrefix(strings.TrimSpace(t), "W/") == etag {
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	hd.Set("Content-Type", "application/x-yaml")
	hd.Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- a YAML index served as application/x-yaml with nosniff
	}
}

// hostedLocally reports whether a local repository among the members (or nested in a virtual member) holds a
// version of the chart, whatever the caller may read (see localNames).
func (h *handler) hostedLocally(ctx context.Context, members []*repo.Repository, name string, depth int) (bool, error) {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			page, err := h.svc.Artifacts.ListAt(ctx, m.ID, name+"/", 1, "", 1)
			if err != nil {
				return false, err
			}
			if len(page) > 0 {
				return true, nil
			}
		case repo.Virtual:
			if depth >= maxVirtualDepth {
				continue
			}
			if ok, err := h.hostedLocally(ctx, h.allMembers(ctx, m), name, depth+1); ok || err != nil {
				return ok, err
			}
		}
	}
	return false, nil
}

// resolve finds a chart version's archive (or provenance file) in rp.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, version string, prov bool, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := chartPath(name, version)
	if prov {
		p += ".prov"
	}
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, name) {
			return nil, fmt.Errorf("%w: chart %s %s", artifact.ErrNotFound, name, version)
		}
		return h.remoteChart(ctx, rp, name, version, prov)
	case repo.Virtual:
		members, err := h.members(r, rp, name, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), name, depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, m := range members {
			a, err := h.resolve(r, m, name, version, prov, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: chart %s %s", artifact.ErrNotFound, name, version)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a chart (through the vulnerability gate) or its provenance file. With the chart's folder in the
// URL (name), the file names one version. A flat file name is served only if exactly one of the ways to read it
// resolves: otherwise a chart named like another chart's version could stand in for it.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, file string) {
	base, prov := strings.CutSuffix(file, ".tgz.prov")
	if !prov {
		var ok bool
		if base, ok = strings.CutSuffix(file, ".tgz"); !ok {
			h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
			return
		}
	}
	var splits [][2]string
	if name == "" {
		splits = splitFile(base)
	} else if v, ok := strings.CutPrefix(base, name+"-"); ok && validName(name) && validVersion(v) {
		splits = [][2]string{{name, v}}
	}
	err := fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path)
	var found *artifact.Artifact
	for _, nv := range splits {
		if aerr := h.authorize(r, rp, nv[0], auth.Read); aerr != nil {
			if isNotFound(err) {
				err = aerr
			}
			continue
		}
		a, rerr := h.resolve(r, rp, nv[0], nv[1], prov, 0, false)
		if rerr != nil {
			if isNotFound(err) { // the first error that is not a 404 wins
				err = rerr
			}
			continue
		}
		if found != nil {
			h.fail(w, fmt.Errorf("%w: %s names more than one chart; use charts/<name>/%s", httpx.ErrNotFound, file, file))
			return
		}
		found = a
	}
	if found == nil {
		h.fail(w, err)
		return
	}
	if prov {
		found.ContentType = "application/pgp-signature"
		format.StreamArtifact(w, r, h.svc, found)
		return
	}
	found.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, found)
}
