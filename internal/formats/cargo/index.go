// SPDX-License-Identifier: Apache-2.0

package cargo

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"strings"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

func (h *handler) base(r *http.Request, rp *repo.Repository) string {
	return h.svc.BaseURL(r) + "/" + Name + "/" + url.PathEscape(rp.Name)
}

// serveDoc serves a generated document with a digest ETag, which cargo revalidates with If-None-Match.
func serveDoc(w http.ResponseWriter, r *http.Request, body []byte, contentType string) {
	sum := sha256.Sum256(body)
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
	hd.Set("Content-Type", contentType)
	hd.Set("Content-Length", strconv.Itoa(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) // #nosec G705 -- an index document served as text/plain or JSON with nosniff
	}
}

// config tells cargo where downloads and the API are, and whether every request needs a token.
func (h *handler) config(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	base := h.base(r, rp)
	b, _ := json.Marshal(map[string]any{"dl": base + "/api/v1/crates", "api": base, "auth-required": !rp.AnonymousRead})
	serveDoc(w, r, b, "application/json")
}

// line is a version's index entry.
type line struct {
	vers   string // without build metadata
	full   string // as published
	cksum  string
	yanked bool
	raw    []byte
	m      *meta // a stored crate's metadata
}

// versions lists a crate's index entries in rp: stored ones, and for remotes the upstream's (only cached crates,
// without entries or upstream requests, if storedOnly). Index entries are those of the name as spelled (in any
// case); with storedOnly, of any spelling. found is false if rp does not have the crate. Through a virtual
// repository, remote versions of a crate a local member hosts under any spelling are left out (dependency
// confusion).
func (h *handler) versions(r *http.Request, rp *repo.Repository, name string, depth int, localOnly, storedOnly bool) (ls []line, found bool, err error) {
	ctx := r.Context()
	folder := fold(name)
	switch rp.Kind {
	case repo.Local, repo.Remote:
		if rp.Kind == repo.Remote && (localOnly || !allowed(rp.Remote, name)) {
			return nil, false, nil
		}
		if rp.Kind == repo.Remote && !storedOnly {
			return h.remoteIndex(ctx, rp, strings.ToLower(name))
		}
		after := ""
		for {
			page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, folder+"/", 2, after, 1000)
			if err != nil {
				return nil, false, err
			}
			for _, a := range page {
				ver, file, _ := strings.Cut(a.Path[len(folder)+1:], "/")
				if file != folder+"-"+ver+".crate" {
					continue
				}
				l := line{vers: ver, full: ver}
				var m meta
				if json.Unmarshal(a.Metadata, &m) == nil && m.Entry.Name != "" {
					if !storedOnly && !strings.EqualFold(m.Entry.Name, name) {
						continue // another spelling: cargo looks that one up by its own name
					}
					raw, err := json.Marshal(m.Entry)
					if err != nil {
						return nil, false, err
					}
					l.full, l.cksum, l.yanked, l.raw, l.m = m.Entry.Vers, m.Entry.Cksum, m.Entry.Yanked, raw, &m
				}
				ls = append(ls, l)
			}
			if len(page) < 1000 {
				return ls, len(ls) > 0, nil
			}
			after = page[len(page)-1].Path
		}
	case repo.Virtual:
		members, err := h.members(r, rp, name, depth)
		if err != nil {
			return nil, false, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), name, depth+1); err != nil {
				return nil, false, err
			}
		}
		seen := map[string]bool{}
		var firstErr error
		for _, m := range members {
			mls, ok, err := h.versions(r, m, name, depth+1, localOnly, storedOnly)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			found = found || ok
			for _, l := range mls {
				if !seen[l.vers] { // the first member to have a version serves it
					seen[l.vers] = true
					ls = append(ls, l)
				}
			}
		}
		if !found && firstErr != nil {
			return nil, false, firstErr
		}
		return ls, found, nil
	}
	return nil, false, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

func sortLines(ls []line) {
	slices.SortStableFunc(ls, func(a, b line) int { return compareVersions(a.vers, b.vers) })
}

// index serves a crate's index file: one JSON entry per version, oldest first.
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	name := p[strings.LastIndex(p, "/")+1:]
	if !validName(name) || indexPath(name) != p {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.authorize(r, rp, name, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	ls, found, err := h.versions(r, rp, name, 0, false, false)
	if err == nil && !found {
		err = fmt.Errorf("%w: crate %s", httpx.ErrNotFound, name)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	sortLines(ls)
	var b bytes.Buffer
	for _, l := range ls {
		if l.raw != nil {
			b.Write(l.raw)
			b.WriteByte('\n')
		}
	}
	serveDoc(w, r, b.Bytes(), "text/plain; charset=utf-8")
}

// resolve finds a version's crate in rp.
func (h *handler) resolve(r *http.Request, rp *repo.Repository, name, ver string, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, cratePath(name, ver))
	case repo.Remote:
		if localOnly || !allowed(rp.Remote, name) {
			return nil, fmt.Errorf("%w: crate %s@%s", artifact.ErrNotFound, name, ver)
		}
		return h.remoteCrate(ctx, rp, name, ver)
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
			a, err := h.resolve(r, m, name, ver, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: crate %s@%s", artifact.ErrNotFound, name, ver)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// download serves a crate, yanked or not, through the vulnerability gate.
func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name, ver string) {
	v, ok := version(ver)
	if !validName(name) || !ok {
		h.fail(w, fmt.Errorf("%w: crate %s@%s", httpx.ErrNotFound, name, ver))
		return
	}
	if err := h.authorize(r, rp, name, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	a, err := h.resolve(r, rp, name, v, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// crateNames adds the folders of the crates stored or cached in rp that the caller may read; through a virtual
// repository, the caller must be able to read the crate in each repository along the way.
func (h *handler) crateNames(r *http.Request, rp *repo.Repository, names map[string]bool, depth int) error {
	found := map[string]bool{}
	switch rp.Kind {
	case repo.Local, repo.Remote:
		entries, err := h.svc.Artifacts.Tree(r.Context(), rp.ID, "", 100000)
		if err != nil {
			return err
		}
		for _, e := range entries {
			if e.Folder && validName(e.Name) {
				found[fold(e.Name)] = true // a remote's cached index is in the folder of the name as spelled
			}
		}
	case repo.Virtual:
		members, err := h.members(r, rp, "", depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.crateNames(r, m, found, depth+1); err != nil {
				return err
			}
		}
	}
	all := h.readsEverything(r, rp)
	for n := range found {
		if all || h.authorize(r, rp, n, auth.Read) == nil {
			names[n] = true
		}
	}
	return nil
}

// search finds crates stored or cached here whose name contains every query term (- and _ alike); it does not
// ask upstreams.
func (h *handler) search(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	q := r.URL.Query()
	perPage, err := strconv.Atoi(q.Get("per_page"))
	if err != nil || perPage <= 0 {
		perPage = 10
	}
	perPage = min(perPage, 100)
	page, err := strconv.Atoi(q.Get("page"))
	if err != nil || page < 1 {
		page = 1
	}
	fold := func(s string) string { return strings.ReplaceAll(strings.ToLower(s), "_", "-") }
	terms := strings.Fields(fold(q.Get("q")))
	names := map[string]bool{}
	if err := h.crateNames(r, rp, names, 0); err != nil {
		h.fail(w, err)
		return
	}
	var matched []string
	for n := range names {
		ok := true
		for _, t := range terms {
			ok = ok && strings.Contains(fold(n), t)
		}
		if ok {
			matched = append(matched, n)
		}
	}
	slices.Sort(matched)
	type crate struct {
		Name        string `json:"name"`
		MaxVersion  string `json:"max_version"`
		Description string `json:"description"`
	}
	crates := []crate{}
	total := 0
	for _, n := range matched {
		ls, _, err := h.versions(r, rp, n, 0, false, true)
		if err != nil {
			h.fail(w, err)
			return
		}
		ls = slices.DeleteFunc(ls, func(l line) bool { return l.yanked })
		if len(ls) == 0 {
			continue
		}
		total++
		if total <= (page-1)*perPage || len(crates) >= perPage {
			continue
		}
		sortLines(ls)
		latest := ls[len(ls)-1]
		c := crate{Name: n, MaxVersion: latest.full}
		if latest.m != nil {
			c.Name, c.Description = latest.m.Entry.Name, latest.m.Description
		}
		crates = append(crates, c)
	}
	httpx.JSON(w, http.StatusOK, map[string]any{"crates": crates, "meta": map[string]int{"total": total}})
}
