// SPDX-License-Identifier: Apache-2.0

package conan

import (
	"fmt"
	"net/http"
	"net/url"
	"path"
	"slices"
	"sort"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

// revision is one recipe or package revision with its time.
type revision struct {
	Revision string `json:"revision"`
	Time     string `json:"time"`
	t        time.Time
}

// revisionList returns rp's revisions in v that the caller may read, newest first. Through a virtual repository the
// members' lists are merged (a revision listed once, from the first member that has it); remote revisions of a
// recipe that a local member hosts are left out, whatever the caller may read, and through nested virtual
// repositories (localOnly).
func (h *handler) revisionList(r *http.Request, rp *repo.Repository, v revs, depth int, localOnly bool, chain []*repo.Repository) ([]revision, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	var out []revision
	switch rp.Kind {
	case repo.Local:
		got, err := h.localRevisions(r, rp, v, chain)
		if err != nil {
			return nil, err
		}
		out = got
	case repo.Remote:
		got, err := h.remoteRevisions(ctx, rp, v)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, x := range got {
			if h.readable(r, chain, v.at(x.Revision).dir()+manifest) {
				out = append(out, x)
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), v.ref.name, depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			got, err := h.revisionList(r, mem, v, depth+1, localOnly || hosted, chain)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for _, x := range got {
				if !slices.ContainsFunc(out, func(y revision) bool { return y.Revision == x.Revision }) {
					out = append(out, x)
				}
			}
		}
		if len(out) == 0 && firstErr != nil {
			return nil, firstErr
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].t.After(out[j].t) })
	for i := range out {
		out[i].Time = out[i].t.UTC().Format(timeLayout)
	}
	return out, nil
}

func (h *handler) authorizeRead(w http.ResponseWriter, r *http.Request, rp *repo.Repository) bool {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return false
	}
	return true
}

func (h *handler) latest(w http.ResponseWriter, r *http.Request, rp *repo.Repository, v revs) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	list, err := h.revisionList(r, rp, v, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(list) == 0 {
		h.fail(w, fmt.Errorf("%w: %s has no revisions", httpx.ErrNotFound, v.api()))
		return
	}
	httpx.JSON(w, http.StatusOK, list[0])
}

func (h *handler) revisions(w http.ResponseWriter, r *http.Request, rp *repo.Repository, v revs) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	list, err := h.revisionList(r, rp, v, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(list) == 0 {
		h.fail(w, fmt.Errorf("%w: %s has no revisions", httpx.ErrNotFound, v.api()))
		return
	}
	reference := v.ref.String()
	if v.pkgid != "" {
		reference += "#" + v.rrev + ":" + v.pkgid
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"reference": reference, "revisions": list})
}

// fileList returns the names of the files of s in rp: from the first member of a virtual repository that has s.
func (h *handler) fileList(r *http.Request, rp *repo.Repository, s scope, depth int, localOnly bool, chain []*repo.Repository) ([]string, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	if !h.readable(r, chain, s.dir()+manifest) {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, s.dir())
	}
	switch rp.Kind {
	case repo.Local:
		return h.localFiles(ctx, rp, s)
	case repo.Remote:
		return h.remoteFiles(ctx, rp, s)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), s.ref.name, depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			got, err := h.fileList(r, mem, s, depth+1, localOnly || hosted, chain)
			if err == nil {
				return got, nil
			}
			if !isNotFound(err) && firstErr == nil {
				firstErr = err
			}
		}
		if firstErr != nil {
			return nil, firstErr
		}
	}
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, s.dir())
}

func (h *handler) files(w http.ResponseWriter, r *http.Request, rp *repo.Repository, s scope) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	names, err := h.fileList(r, rp, s, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	files := map[string]struct{}{}
	for _, n := range names {
		files[n] = struct{}{}
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"files": files})
}

// resolveFile returns a file of s from rp: through a virtual repository, from the first member that has it.
func (h *handler) resolveFile(r *http.Request, rp *repo.Repository, s scope, file string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	p := s.dir() + file
	switch rp.Kind {
	case repo.Local:
		if _, err := h.localFiles(ctx, rp, s); err != nil {
			return nil, err // an incomplete revision is not served
		}
		return h.svc.Artifacts.Get(ctx, rp.ID, p)
	case repo.Remote:
		return h.remoteFile(ctx, rp, s, file)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			break
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), s.ref.name, depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if ((localOnly || hosted) && mem.Kind == repo.Remote) || h.svc.Auth.Authorize(r, mem, p, auth.Read) != nil {
				continue
			}
			a, err := h.resolveFile(r, mem, s, file, depth+1, localOnly || hosted)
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
	return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
}

func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, s scope, file string) {
	if err := h.svc.Auth.Authorize(r, rp, s.dir()+file, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolveFile(r, rp, s, file, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentTypeOf(path.Base(a.Path))
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// packages returns the packages of a recipe revision in rp and their settings, merged through a virtual
// repository (a package ID listed once, from the first member that has it).
func (h *handler) packages(r *http.Request, rp *repo.Repository, s scope, depth int, localOnly bool, chain []*repo.Repository) (map[string]packageInfo, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	switch rp.Kind {
	case repo.Local:
		return h.localPackages(r, rp, s, chain)
	case repo.Remote:
		got, err := h.remotePackages(ctx, rp, s)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for pkgid := range got {
			if !h.readable(r, chain, s.ref.path()+"/"+s.rrev+"/package/"+pkgid+"/") {
				delete(got, pkgid)
			}
		}
		return got, nil
	case repo.Virtual:
		out := map[string]packageInfo{}
		if depth >= maxVirtualDepth {
			return out, nil
		}
		hosted, err := h.hosts(ctx, h.allMembers(ctx, rp), s.ref.name, depth+1)
		if err != nil {
			return nil, err
		}
		var firstErr error
		for _, mem := range h.allMembers(ctx, rp) {
			if (localOnly || hosted) && mem.Kind == repo.Remote {
				continue
			}
			got, err := h.packages(r, mem, s, depth+1, localOnly || hosted, chain)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for k, v := range got {
				if _, ok := out[k]; !ok {
					out[k] = v
				}
			}
		}
		if len(out) == 0 && firstErr != nil {
			return nil, firstErr
		}
		return out, nil
	}
	return nil, nil
}

func (h *handler) packageSearch(w http.ResponseWriter, r *http.Request, rp *repo.Repository, s scope) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	got, err := h.packages(r, rp, s, 0, false, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	if got == nil {
		got = map[string]packageInfo{}
	}
	httpx.JSON(w, http.StatusOK, got)
}

// found is a reference a search found, and whether it came from a local repository.
type found struct {
	ref   ref
	local bool
}

// references returns the references in rp that match, merged through a virtual repository. Remote references to
// a recipe that a local member (at any depth) hosts are left out, whatever the caller may read.
func (h *handler) references(r *http.Request, rp *repo.Repository, q url.Values, match func(ref) bool, depth int, chain []*repo.Repository) ([]found, error) {
	ctx := r.Context()
	chain = append(slices.Clip(chain), rp)
	var out []found
	switch rp.Kind {
	case repo.Local:
		all, err := h.localReferences(r, rp, chain)
		if err != nil {
			return nil, err
		}
		for _, f := range all {
			if match(f) {
				out = append(out, found{f, true})
			}
		}
	case repo.Remote:
		got, err := h.remoteSearch(ctx, rp, q)
		if isNotFound(err) {
			return nil, nil
		}
		if err != nil {
			return nil, err
		}
		for _, f := range got {
			if match(f) && h.readable(r, chain, f.path()+"/") { // the server's own matching, whatever the upstream's
				out = append(out, found{f, false})
			}
		}
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil, nil
		}
		members := h.allMembers(ctx, rp)
		hosted := map[string]bool{}
		var firstErr error
		for _, mem := range members {
			got, err := h.references(r, mem, q, match, depth+1, chain)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			for _, f := range got {
				if !f.local {
					known, ok := hosted[f.ref.name]
					if !ok {
						if known, err = h.hosts(ctx, members, f.ref.name, depth+1); err != nil {
							return nil, err
						}
						hosted[f.ref.name] = known
					}
					if known {
						continue
					}
				}
				if !slices.ContainsFunc(out, func(x found) bool { return x.ref == f.ref }) {
					out = append(out, f)
				}
			}
		}
		if len(out) == 0 && firstErr != nil {
			return nil, firstErr
		}
	}
	return out, nil
}

// search answers a recipe search: q is a reference pattern (* and ? match any characters and one). A pattern
// without a slash matches names, else whole references (name/version@user/channel, or name/version for a
// reference without user and channel). Matching ignores case unless ignorecase=false.
func (h *handler) search(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if !h.authorizeRead(w, r, rp) {
		return
	}
	q := r.URL.Query()
	pattern := q.Get("q")
	if pattern == "" {
		pattern = "*"
	}
	fold := !strings.EqualFold(q.Get("ignorecase"), "false")
	match := func(f ref) bool {
		if !strings.Contains(pattern, "/") {
			return globMatch(pattern, f.name, fold)
		}
		if globMatch(pattern, f.String(), fold) {
			return true
		}
		return f.user == "_" && f.channel == "_" && globMatch(pattern, f.name+"/"+f.version, fold)
	}
	got, err := h.references(r, rp, url.Values{"q": {pattern}, "ignorecase": {fmt.Sprint(fold)}}, match, 0, nil)
	if err != nil {
		h.fail(w, err)
		return
	}
	results := make([]string, 0, len(got))
	for _, f := range got {
		results = append(results, f.ref.String())
	}
	sort.Strings(results)
	httpx.JSON(w, http.StatusOK, map[string]any{"results": results})
}

// globMatch matches s against a pattern of literal characters, * (any run) and ? (any one).
func globMatch(pattern, s string, fold bool) bool {
	if fold {
		pattern, s = strings.ToLower(pattern), strings.ToLower(s)
	}
	p, t := []rune(pattern), []rune(s)
	pi, ti, star, mark := 0, 0, -1, 0
	for ti < len(t) {
		switch {
		case pi < len(p) && (p[pi] == '?' || p[pi] == t[ti]):
			pi++
			ti++
		case pi < len(p) && p[pi] == '*':
			star, mark = pi, ti
			pi++
		case star >= 0:
			pi, mark = star+1, mark+1
			ti = mark
		default:
			return false
		}
	}
	for pi < len(p) && p[pi] == '*' {
		pi++
	}
	return pi == len(p)
}
