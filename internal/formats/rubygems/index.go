// SPDX-License-Identifier: Apache-2.0

package rubygems

import (
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/md5" // #nosec G501 -- the compact index names each entry's MD5; not used for security
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/vuln"
)

// storedGem is a gem version stored in a local repository.
type storedGem struct {
	spec *gemSpec
	a    *artifact.Artifact
}

func (g storedGem) key() string { return key(g.spec.Version, g.spec.Platform) }

// localGems lists a local repository's gem versions: one gem's, or all of them if gem is empty.
func (h *handler) localGems(ctx context.Context, rp *repo.Repository, gem string) ([]storedGem, error) {
	prefix, depth := gem+"/", 1
	if gem == "" {
		prefix, depth = "", 2
	}
	var out []storedGem
	after := ""
	for {
		page, err := h.svc.Artifacts.ListAt(ctx, rp.ID, prefix, depth, after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if !strings.HasSuffix(a.Path, ".gem") || strings.HasPrefix(a.Path, dirMeta+"/") {
				continue
			}
			var s gemSpec
			if json.Unmarshal(a.Metadata, &s) != nil || s.Name == "" || !strings.HasPrefix(a.Path, s.Name+"/") {
				continue
			}
			out = append(out, storedGem{spec: &s, a: a})
		}
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}

func compareVersions(a, b string) int {
	if c, ok := vuln.CompareVersions("RubyGems", a, b); ok {
		return c
	}
	return strings.Compare(a, b)
}

// comparePlatforms orders ruby (the pure-Ruby gem) first.
func comparePlatforms(a, b string) int {
	switch {
	case a == b:
		return 0
	case a == "ruby":
		return -1
	case b == "ruby":
		return 1
	}
	return strings.Compare(a, b)
}

// requirement writes constraints as the compact index does: "~> 1.0&>= 1.0.2".
func requirement(cs [][2]string) string {
	if len(cs) == 0 {
		return ">= 0"
	}
	parts := make([]string, len(cs))
	for i, c := range cs {
		parts[i] = c[0] + " " + c[1]
	}
	return strings.Join(parts, "&")
}

// infoDoc is a gem's compact index entry for stored versions, oldest first.
func infoDoc(gems []storedGem) []byte {
	slices.SortStableFunc(gems, func(a, b storedGem) int {
		if c := compareVersions(a.spec.Version, b.spec.Version); c != 0 {
			return c
		}
		return comparePlatforms(a.spec.Platform, b.spec.Platform)
	})
	var b strings.Builder
	b.WriteString("---\n")
	for _, g := range gems {
		var deps []string
		for _, d := range g.spec.Dependencies {
			if d.Type == "runtime" {
				deps = append(deps, d.Name+":"+requirement(d.Requirements))
			}
		}
		reqs := []string{"checksum:" + strings.TrimPrefix(g.a.Digest, "sha256:")}
		if len(g.spec.RequiredRuby) > 0 {
			reqs = append(reqs, "ruby:"+requirement(g.spec.RequiredRuby))
		}
		if len(g.spec.RequiredRubygems) > 0 {
			reqs = append(reqs, "rubygems:"+requirement(g.spec.RequiredRubygems))
		}
		fmt.Fprintf(&b, "%s %s|%s\n", g.key(), strings.Join(deps, ","), strings.Join(reqs, ","))
	}
	return []byte(b.String())
}

// mergeGems keeps the first version of each key.
func mergeGems(dst, src []storedGem) []storedGem {
	for _, g := range src {
		if !slices.ContainsFunc(dst, func(o storedGem) bool { return o.key() == g.key() }) {
			dst = append(dst, g)
		}
	}
	return dst
}

func md5Hex(b []byte) string {
	sum := md5.Sum(b) // #nosec G401 -- see the import
	return hex.EncodeToString(sum[:])
}

// serveDoc writes a generated index document. Range requests are ignored: Bundler appends a partial response to
// its copy, which is only right for documents that grow by appending, and generated ones are rewritten.
func serveDoc(w http.ResponseWriter, r *http.Request, body []byte, contentType string) {
	sum := sha256.Sum256(body)
	etag := `"` + md5Hex(body) + `"`
	w.Header().Set("ETag", etag)
	w.Header().Set("Repr-Digest", "sha-256=:"+base64.StdEncoding.EncodeToString(sum[:])+":")
	w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
	w.Header().Set("Accept-Ranges", "none")
	if etagMatch(r.Header.Get("If-None-Match"), etag) {
		w.WriteHeader(http.StatusNotModified)
		return
	}
	w.Header().Set("Content-Type", contentType)
	w.Header().Set("Content-Length", fmt.Sprint(len(body)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(body) // #nosec G705 -- an index document, served as text/plain or binary with nosniff
	}
}

func etagMatch(header, etag string) bool {
	for t := range strings.SplitSeq(header, ",") {
		t = strings.TrimPrefix(strings.TrimSpace(t), "W/")
		if t == etag || t == "*" {
			return true
		}
	}
	return false
}

// info serves a gem's compact index entry.
func (h *handler) info(w http.ResponseWriter, r *http.Request, rp *repo.Repository, gem string) {
	if !validName(gem) {
		h.fail(w, fmt.Errorf("%w: invalid gem name", httpx.ErrNotFound))
		return
	}
	if err := h.authorize(r, rp, gem, auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	raw, gems, err := h.infoFor(r, rp, gem, 0, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	if raw == nil {
		if len(gems) == 0 {
			h.fail(w, fmt.Errorf("%w: gem %s", httpx.ErrNotFound, gem))
			return
		}
		raw = infoDoc(gems)
	}
	serveDoc(w, r, raw, "text/plain; charset=utf-8")
}

// infoFor finds a gem's entry in rp: a remote's as its upstream wrote it (raw), or stored versions. In a virtual
// repository, versions from local members are merged; a gem no local member hosts comes from the first remote
// member that has it, and a gem one does is never taken from a remote (dependency confusion).
func (h *handler) infoFor(r *http.Request, rp *repo.Repository, gem string, depth int, localOnly bool) ([]byte, []storedGem, error) {
	switch rp.Kind {
	case repo.Local:
		gems, err := h.localGems(r.Context(), rp, gem)
		return nil, gems, err
	case repo.Remote:
		if localOnly {
			return nil, nil, nil
		}
		raw, err := h.remoteInfo(r.Context(), rp, gem)
		return raw, nil, err
	case repo.Virtual:
		members, err := h.members(r, rp, gem, depth)
		if err != nil {
			return nil, nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(r.Context(), h.allMembers(r.Context(), rp), gem, depth+1); err != nil {
				return nil, nil, err
			}
		}
		var merged []storedGem
		var firstErr error
		for _, m := range members {
			raw, gems, err := h.infoFor(r, m, gem, depth+1, localOnly)
			if err != nil {
				if !isNotFound(err) && firstErr == nil {
					firstErr = err
				}
				continue
			}
			if raw != nil {
				return raw, nil, nil
			}
			merged = mergeGems(merged, gems)
		}
		if len(merged) == 0 && firstErr != nil {
			return nil, nil, firstErr
		}
		return nil, merged, nil
	}
	return nil, nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// listing is what a repository's versions file, names and legacy indexes are built from: the stored gems of
// the local repositories it reaches and the versions files of the remote ones, with the caller's permissions.
type listing struct {
	h  *handler
	r  *http.Request
	rp *repo.Repository
	// local maps each readable locally hosted gem to its versions, merged across local repositories.
	local map[string][]storedGem
	// hosted holds every gem a local repository hosts, readable or not.
	hosted  map[string]bool
	remotes []remoteLeaf
	// inputs identifies what the documents are built from (gem files and remote versions files, as filtered for
	// the caller). Nothing about the caller goes into it.
	inputs string
	// memoizable is true when inputs alone determine the documents: no remote's lines are filtered per gem.
	memoizable bool
	updated    time.Time
}

type remoteLeaf struct {
	rp       *repo.Repository
	versions *artifact.Artifact
	// everything is true if the caller may read every gem, so lines need no per-gem checks.
	everything bool
}

// leaves lists the local and remote repositories rp reaches, in member order: all of them, or (readable) only
// those the caller may read the root of along the way.
func (h *handler) leaves(r *http.Request, rp *repo.Repository, depth int, readable bool, seen map[int64]bool, out *[]*repo.Repository) {
	if seen[rp.ID] {
		return
	}
	seen[rp.ID] = true
	if rp.Kind != repo.Virtual {
		*out = append(*out, rp)
		return
	}
	if depth >= maxVirtualDepth {
		return
	}
	members := h.allMembers(r.Context(), rp)
	if readable {
		members, _ = h.members(r, rp, "", depth)
	}
	for _, m := range members {
		h.leaves(r, m, depth+1, readable, seen, out)
	}
}

func (h *handler) newListing(r *http.Request, rp *repo.Repository) (*listing, error) {
	ctx := r.Context()
	l := &listing{h: h, r: r, rp: rp, local: map[string][]storedGem{}, hosted: map[string]bool{}}
	var all, readable []*repo.Repository
	h.leaves(r, rp, 0, false, map[int64]bool{}, &all)
	h.leaves(r, rp, 0, true, map[int64]bool{}, &readable)
	readableIDs := map[int64]bool{}
	for _, leaf := range readable {
		readableIDs[leaf.ID] = true
	}
	tag := sha256.New()
	fmt.Fprintf(tag, "%d\x00", rp.ID)
	l.memoizable = true
	topAll := h.readsEverything(r, rp)
	for _, leaf := range all {
		if leaf.Kind != repo.Local {
			continue
		}
		gems, err := h.localGems(ctx, leaf, "")
		if err != nil {
			return nil, err
		}
		canRead := readableIDs[leaf.ID]
		leafAll := canRead && h.readsEverything(r, leaf)
		readOK := map[string]bool{}
		for _, g := range gems {
			l.hosted[g.spec.Name] = true
			if !canRead {
				continue
			}
			ok, seen := readOK[g.spec.Name]
			if !seen {
				ok = (leafAll || h.authorize(r, leaf, g.spec.Name, auth.Read) == nil) &&
					(topAll || h.authorize(r, rp, g.spec.Name, auth.Read) == nil)
				readOK[g.spec.Name] = ok
			}
			if ok {
				l.local[g.spec.Name] = mergeGems(l.local[g.spec.Name], []storedGem{g})
				fmt.Fprintf(tag, "%d %s %s\n", leaf.ID, g.a.Path, g.a.Digest)
				if g.a.UpdatedAt.After(l.updated) {
					l.updated = g.a.UpdatedAt
				}
			}
		}
	}
	for _, leaf := range readable {
		if leaf.Kind != repo.Remote {
			continue
		}
		a, err := h.remoteVersions(ctx, leaf)
		if err != nil {
			h.svc.Log.Warn("remote versions file unavailable; listing without it", "repo", leaf.Name, "err", err)
			continue
		}
		everything := topAll && h.readsEverything(r, leaf)
		l.memoizable = l.memoizable && everything
		l.remotes = append(l.remotes, remoteLeaf{rp: leaf, versions: a, everything: everything})
		fmt.Fprintf(tag, "%d %s\n", leaf.ID, a.Digest)
		if a.UpdatedAt.After(l.updated) {
			l.updated = a.UpdatedAt
		}
	}
	l.inputs = hex.EncodeToString(tag.Sum(nil))
	return l, nil
}

// each calls fn for every line of the versions file: a gem, a comma-separated list of version keys (a leading
// "-" removes a version listed before) and the MD5 of the gem's info entry. Locally hosted gems come first; then
// each remote's lines, without gems hosted locally or listed by an earlier remote. A gem may have several lines.
func (l *listing) each(fn func(gem, versions, md5 string) error) error {
	for _, gem := range sortedKeys(l.local) {
		gems := l.local[gem]
		info := infoDoc(gems) // sorts gems
		keys := make([]string, len(gems))
		for i, g := range gems {
			keys[i] = g.key()
		}
		if err := fn(gem, strings.Join(keys, ","), md5Hex(info)); err != nil {
			return err
		}
	}
	claimed := map[string]bool{}
	for _, leaf := range l.remotes {
		mine := map[string]bool{}
		err := l.remoteLines(leaf, func(gem, versions, sum string) error {
			if l.hosted[gem] || claimed[gem] || !allowed(leaf.rp.Remote, gem) {
				return nil
			}
			if !leaf.everything && (l.h.authorize(l.r, leaf.rp, gem, auth.Read) != nil || l.h.authorize(l.r, l.rp, gem, auth.Read) != nil) {
				return nil
			}
			mine[gem] = true
			return fn(gem, versions, sum)
		})
		if err != nil {
			return err
		}
		for gem := range mine {
			claimed[gem] = true
		}
	}
	return nil
}

// remoteLines reads a cached upstream versions file.
func (l *listing) remoteLines(leaf remoteLeaf, fn func(gem, versions, md5 string) error) error {
	rc, err := l.h.svc.Blobs.Open(l.r.Context(), leaf.versions.Digest, leaf.versions.Size, 0, leaf.versions.Size)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	sc := bufio.NewScanner(rc)
	sc.Buffer(make([]byte, 64<<10), 16<<20)
	body := false
	for sc.Scan() {
		line := sc.Text()
		if !body {
			body = line == "---"
			continue
		}
		f := strings.Fields(line)
		if len(f) != 3 || !validName(f[0]) {
			continue
		}
		if err := fn(f[0], f[1], f[2]); err != nil {
			return err
		}
	}
	return sc.Err()
}

func (h *handler) versions(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	l, err := h.newListing(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	// The ETag is the MD5 of the body, which Bundler 2.4 and older check the file against. Building a large
	// versions file only to answer 304 is avoided by remembering the MD5 for the same inputs.
	if l.memoizable {
		if sum, ok := h.versionsMD5(l.inputs); ok && etagMatch(r.Header.Get("If-None-Match"), `"`+sum+`"`) {
			w.Header().Set("ETag", `"`+sum+`"`)
			w.Header().Set("Cache-Control", "private, max-age=0, must-revalidate")
			w.WriteHeader(http.StatusNotModified)
			return
		}
	}
	var buf bytes.Buffer
	bw := bufio.NewWriterSize(&buf, 64<<10)
	updated := l.updated
	if updated.IsZero() {
		updated = time.Unix(0, 0)
	}
	fmt.Fprintf(bw, "created_at: %s\n---\n", updated.UTC().Format(time.RFC3339))
	err = l.each(func(gem, versions, sum string) error {
		_, err := fmt.Fprintf(bw, "%s %s %s\n", gem, versions, sum)
		return err
	})
	if err == nil {
		err = bw.Flush()
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	if l.memoizable {
		h.rememberVersionsMD5(l.inputs, md5Hex(buf.Bytes()))
	}
	serveDoc(w, r, buf.Bytes(), "text/plain; charset=utf-8")
}

// versionsMD5 returns the MD5 of the versions file last built from inputs.
func (h *handler) versionsMD5(inputs string) (string, bool) {
	h.mu.Lock()
	defer h.mu.Unlock()
	sum, ok := h.md5s[inputs]
	return sum, ok
}

func (h *handler) rememberVersionsMD5(inputs, sum string) {
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.md5s == nil || len(h.md5s) >= 1024 {
		h.md5s = map[string]string{}
	}
	h.md5s[inputs] = sum
}

func (h *handler) names(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	l, err := h.newListing(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	set := map[string]bool{}
	if err := l.each(func(gem, _, _ string) error { set[gem] = true; return nil }); err != nil {
		h.fail(w, err)
		return
	}
	var b bytes.Buffer
	b.WriteString("---\n")
	for _, n := range sortedKeys(set) {
		b.WriteString(n + "\n")
	}
	serveDoc(w, r, b.Bytes(), "text/plain; charset=utf-8")
}

// specs serves a legacy index: a remote's from its upstream; otherwise built from the versions file's entries.
func (h *handler) specs(w http.ResponseWriter, r *http.Request, rp *repo.Repository, file string) {
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote && len(rp.Remote.Include) == 0 && len(rp.Remote.Exclude) == 0 && h.readsEverything(r, rp) {
		a, err := h.cached(r.Context(), rp, dirMeta+"/"+file, upstreamURL(rp, file), metadataTTL(rp), maxIndex)
		if err != nil {
			h.fail(w, err)
			return
		}
		format.StreamArtifact(w, r, h.svc, a)
		return
	}
	l, err := h.newListing(r, rp)
	if err != nil {
		h.fail(w, err)
		return
	}
	type tuple struct{ name, version, platform string }
	keys := map[string][]string{}
	err = l.each(func(gem, versions, _ string) error {
		for k := range strings.SplitSeq(versions, ",") {
			if removed, ok := strings.CutPrefix(k, "-"); ok {
				keys[gem] = slices.DeleteFunc(keys[gem], func(o string) bool { return o == removed })
			} else if !slices.Contains(keys[gem], k) {
				keys[gem] = append(keys[gem], k)
			}
		}
		return nil
	})
	if err != nil {
		h.fail(w, err)
		return
	}
	var list []tuple
	for _, gem := range sortedKeys(keys) {
		latest := map[string]string{} // platform: version
		for _, k := range keys[gem] {
			v, p := splitKey(k)
			pre := prerelease(v)
			switch file {
			case "prerelease_specs.4.8.gz":
				if pre {
					list = append(list, tuple{gem, v, p})
				}
			case "specs.4.8.gz":
				if !pre {
					list = append(list, tuple{gem, v, p})
				}
			default:
				if !pre && (latest[p] == "" || compareVersions(v, latest[p]) > 0) {
					latest[p] = v
				}
			}
		}
		for _, p := range sortedKeys(latest) {
			list = append(list, tuple{gem, latest[p], p})
		}
	}
	slices.SortStableFunc(list, func(a, b tuple) int {
		if c := strings.Compare(a.name, b.name); c != 0 {
			return c
		}
		return compareVersions(a.version, b.version)
	})
	array := make([]any, len(list))
	for i, t := range list {
		array[i] = []any{t.name, rbVersion(t.version), t.platform}
	}
	var b bytes.Buffer
	zw := gzip.NewWriter(&b)
	_, _ = zw.Write(marshal(array))
	_ = zw.Close()
	serveDoc(w, r, b.Bytes(), "application/octet-stream")
}

// resolve finds a gem version: its .gem file, or with quick a remote's quick specification (for a local version,
// its .gem, whose specification the caller turns into one).
func (h *handler) resolve(r *http.Request, rp *repo.Repository, c candidate, quick bool, depth int, localOnly bool) (*artifact.Artifact, error) {
	ctx := r.Context()
	switch rp.Kind {
	case repo.Local:
		return h.svc.Artifacts.Get(ctx, rp.ID, c.name+"/"+c.name+"-"+c.key+".gem")
	case repo.Remote:
		if localOnly {
			return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, c.name)
		}
		if !allowed(rp.Remote, c.name) {
			return nil, fmt.Errorf("%w: gem %s", artifact.ErrNotFound, c.name)
		}
		if quick {
			return h.remoteQuick(ctx, rp, c)
		}
		return h.remoteGem(ctx, rp, c)
	case repo.Virtual:
		members, err := h.members(r, rp, c.name, depth)
		if err != nil {
			return nil, err
		}
		if !localOnly {
			if localOnly, err = h.hostedLocally(ctx, h.allMembers(ctx, rp), c.name, depth+1); err != nil {
				return nil, err
			}
		}
		var firstErr error
		for _, m := range members {
			a, err := h.resolve(r, m, c, quick, depth+1, localOnly)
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
		return nil, fmt.Errorf("%w: %s-%s", artifact.ErrNotFound, c.name, c.key)
	}
	return nil, fmt.Errorf("unknown repository kind %q", rp.Kind)
}

// find tries each reading of a full name that the caller may read.
func (h *handler) find(r *http.Request, rp *repo.Repository, full string, quick bool) (*artifact.Artifact, error) {
	var authErr error
	for _, c := range candidates(full) {
		if err := h.authorize(r, rp, c.name, auth.Read); err != nil {
			authErr = err
			continue
		}
		a, err := h.resolve(r, rp, c, quick, 0, false)
		if err == nil || !isNotFound(err) {
			return a, err
		}
	}
	if authErr != nil {
		return nil, authErr
	}
	return nil, fmt.Errorf("%w: %s", httpx.ErrNotFound, full)
}

func (h *handler) download(w http.ResponseWriter, r *http.Request, rp *repo.Repository, full string) {
	a, err := h.find(r, rp, full, false)
	if err != nil {
		h.fail(w, err)
		return
	}
	format.ServeArtifact(w, r, h.svc, rp, a)
}

// quick serves a version's quick specification (zlib-deflated Marshal of its Gem::Specification).
func (h *handler) quick(w http.ResponseWriter, r *http.Request, rp *repo.Repository, full string) {
	a, err := h.find(r, rp, full, true)
	if err != nil {
		h.fail(w, err)
		return
	}
	if !strings.HasSuffix(a.Path, ".gem") {
		format.StreamArtifact(w, r, h.svc, a)
		return
	}
	var s gemSpec
	if err := json.Unmarshal(a.Metadata, &s); err != nil || s.Name == "" {
		h.fail(w, errors.Join(errors.New("the gem's specification is missing"), err))
		return
	}
	var b bytes.Buffer
	zw := zlib.NewWriter(&b)
	_, _ = zw.Write(quickSpec(&s))
	_ = zw.Close()
	serveDoc(w, r, b.Bytes(), "application/octet-stream")
}
