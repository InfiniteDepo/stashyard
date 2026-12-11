// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"io"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// keptIndexesGen is how many generated repodata.json (whole, for every caller) the handler keeps in memory,
	// zstd-compressed.
	keptIndexesGen = 8
	// keptViews is how many filtered views (for callers who may not read everything) it keeps.
	keptViews = 32
	// filteredTTL is how long a filtered view is kept.
	filteredTTL = time.Minute
)

// source is a member a generated repodata.json takes records from: the repositories from the generated one down
// to it, and for a remote the cached repodata blob its records come from.
type source struct {
	path   []*repo.Repository
	remote bool
	digest string
	size   int64
	zst    bool
}

// run is a stretch of consecutive records of one section that come from one source.
type run struct{ src, n int }

// genIndex is a generated repodata.json, kept zstd-compressed, with the plain document's checksum and size, and
// where its records come from (so a filtered view can be derived from it without the members).
type genIndex struct {
	zst       []byte
	plainSum  string
	plainSize int64
	sources   []source
	runs      map[string][]run
	order     int
	expires   time.Time
}

// localPkg is a stored package of a subdir, its record and its source.
type localPkg struct {
	src           int
	file, section string
	record        json.RawMessage
}

type plan struct {
	subdir  string
	locals  []localPkg
	sources []source
	inputs  hash.Hash
}

func sectionOf(file string) string {
	if strings.HasSuffix(file, ".conda") {
		return "packages.conda"
	}
	return "packages"
}

// collect adds rp's part of a subdir to the plan, whatever the caller may read (views are filtered afterwards):
// stored packages, and remote members' repodata. path holds the repositories above rp.
func (h *handler) collect(ctx context.Context, rp *repo.Repository, subdir string, depth int, path []*repo.Repository, p *plan) error {
	path = append(slices.Clip(path), rp)
	fmt.Fprintf(p.inputs, "repo %d %s\n", rp.ID, rp.Kind)
	switch rp.Kind {
	case repo.Local:
		src := len(p.sources)
		p.sources = append(p.sources, source{path: path})
		after := ""
		for {
			page, err := h.svc.Artifacts.List(ctx, rp.ID, subdir+"/", after, 1000)
			if err != nil {
				return err
			}
			for _, a := range page {
				file := strings.TrimPrefix(a.Path, subdir+"/")
				if strings.Contains(file, "/") || extOf(file) == "" {
					continue
				}
				var m meta
				if json.Unmarshal(a.Metadata, &m) != nil || m.Record == nil {
					continue
				}
				rec, err := json.Marshal(m.Record)
				if err != nil {
					return err
				}
				p.locals = append(p.locals, localPkg{src: src, file: file, section: sectionOf(file), record: rec})
				fmt.Fprintf(p.inputs, "%s %s\n", a.Path, a.Digest)
			}
			if len(page) < 1000 {
				break
			}
			after = page[len(page)-1].Path
		}
	case repo.Remote:
		a, zst, err := h.upstreamRepodata(ctx, rp, subdir)
		if isNotFound(err) {
			return nil // the upstream has no such subdir
		}
		if err != nil {
			return err
		}
		p.sources = append(p.sources, source{path: path, remote: true, digest: a.Digest, size: a.Size, zst: zst})
		fmt.Fprintf(p.inputs, "repodata %s\n", a.Digest)
	case repo.Virtual:
		if depth >= maxVirtualDepth {
			return nil
		}
		for _, m := range h.allMembers(ctx, rp) {
			if err := h.collect(ctx, m, subdir, depth+1, path, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// generate returns a local or virtual repository's repodata.json for a subdir as the caller may see it: the whole
// document (built once for every caller), or a view of it filtered by path.
func (h *handler) generate(r *http.Request, rp *repo.Repository, subdir string) (*genIndex, error) {
	ctx := r.Context()
	p := &plan{subdir: subdir, inputs: sha256.New()}
	fmt.Fprintf(p.inputs, "%d %s %s\n", rp.ID, rp.Name, subdir)
	if err := h.collect(ctx, rp, subdir, 0, nil, p); err != nil {
		return nil, err
	}
	var hosted map[string]bool
	if rp.Kind == repo.Virtual && slices.ContainsFunc(p.sources, func(s source) bool { return s.remote }) {
		var err error
		if hosted, err = h.hostedNames(ctx, rp); err != nil {
			return nil, err
		}
		fmt.Fprintf(p.inputs, "hosted %s\n", strings.Join(slices.Sorted(maps.Keys(hosted)), " "))
	}
	key := hex.EncodeToString(p.inputs.Sum(nil))
	h.mu.Lock()
	g := h.gens[key]
	h.mu.Unlock()
	if g == nil {
		v, err, _ := h.building.Do("gen\x00"+key, func() (any, error) {
			g, err := h.build(context.WithoutCancel(ctx), p, hosted)
			if err != nil {
				return nil, err
			}
			h.mu.Lock()
			defer h.mu.Unlock()
			h.seq++
			g.order = h.seq
			evict(h.gens, keptIndexesGen)
			h.gens[key] = g
			return g, nil
		})
		if err != nil {
			return nil, err
		}
		g = v.(*genIndex)
	}
	return h.view(r, g, key, subdir)
}

// evict drops the oldest entries of a cache until one more fits.
func evict(m map[string]*genIndex, limit int) {
	for len(m) >= limit {
		oldest := ""
		for k, g := range m {
			if oldest == "" || g.order < m[oldest].order {
				oldest = k
			}
		}
		delete(m, oldest)
	}
}

// view returns the part of a generated document the caller may read: the document itself when the caller reads
// everything in every repository its records come through, or else a copy filtered by path, kept for a minute.
func (h *handler) view(r *http.Request, g *genIndex, key, subdir string) (*genIndex, error) {
	everything := map[int64]bool{}
	chains := make([][]*repo.Repository, len(g.sources))
	dropped := make([]bool, len(g.sources))
	filtered := false
	for i, s := range g.sources {
		for _, x := range s.path {
			e, ok := everything[x.ID]
			if !ok {
				e = h.readsEverything(r, x)
				everything[x.ID] = e
			}
			if e {
				continue
			}
			filtered = true
			if h.svc.Auth.Authorize(r, x, "", auth.Read) != nil {
				dropped[i] = true
			}
			chains[i] = append(chains[i], x)
		}
	}
	if !filtered {
		return g, nil
	}
	vkey := key + "\x00" + h.svc.Auth.Actor(r)
	h.mu.Lock()
	v := h.views[vkey]
	if v != nil && time.Now().After(v.expires) {
		delete(h.views, vkey)
		v = nil
	}
	h.mu.Unlock()
	if v != nil {
		return v, nil
	}
	res, err, _ := h.building.Do("view\x00"+vkey, func() (any, error) {
		d, err := zstd.NewReader(bytes.NewReader(g.zst), zstd.WithDecoderMaxMemory(1<<30))
		if err != nil {
			return nil, err
		}
		defer d.Close()
		sections := map[string]*section{"packages": newSection(), "packages.conda": newSection()}
		pos := map[string]*struct{ run, left int }{}
		err = eachRecord(d, func(sec, file string, raw json.RawMessage) error {
			c := pos[sec]
			if c == nil {
				c = &struct{ run, left int }{run: -1}
				pos[sec] = c
			}
			for c.left == 0 {
				if c.run++; c.run >= len(g.runs[sec]) {
					return fmt.Errorf("generated repodata.json does not match its sources")
				}
				c.left = g.runs[sec][c.run].n
			}
			c.left--
			src := g.runs[sec][c.run].src
			if dropped[src] {
				return nil
			}
			for _, x := range chains[src] {
				if h.svc.Auth.Authorize(r, x, subdir+"/"+file, auth.Read) != nil {
					return nil
				}
			}
			sections[sec].add(file, raw)
			return nil
		})
		if err != nil {
			return nil, err
		}
		v, err := assemble(subdir, sections)
		if err != nil {
			return nil, err
		}
		v.expires = time.Now().Add(filteredTTL)
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		v.order = h.seq
		evict(h.views, keptViews)
		h.views[vkey] = v
		return v, nil
	})
	if err != nil {
		return nil, err
	}
	return res.(*genIndex), nil
}

// section is one of repodata.json's package objects being written, zstd-compressed (a virtual repository over
// conda-forge writes hundreds of MiB of records), and the sources of its records in order.
type section struct {
	buf   bytes.Buffer
	zw    *zstd.Encoder
	first bool
	runs  []run
}

func newSection() *section {
	s := &section{first: true}
	s.zw, _ = zstd.NewWriter(&s.buf, zstd.WithEncoderLevel(zstd.SpeedFastest))
	return s
}

func (s *section) add(file string, rec []byte) {
	if !s.first {
		_, _ = s.zw.Write([]byte(","))
	}
	s.first = false
	k, _ := json.Marshal(file)
	_, _ = s.zw.Write(k)
	_, _ = s.zw.Write([]byte(":"))
	_, _ = s.zw.Write(rec)
}

func (s *section) addFrom(src int, file string, rec []byte) {
	s.add(file, rec)
	if n := len(s.runs); n > 0 && s.runs[n-1].src == src {
		s.runs[n-1].n++
		return
	}
	s.runs = append(s.runs, run{src: src, n: 1})
}

// matches reports whether a record names the package its file name does (conda solves on the record, so a
// record under another file name could stand in for a locally hosted package).
func matches(file string, raw json.RawMessage) (string, bool) {
	name, version, build, _, ok := splitFile(file)
	if !ok {
		return "", false
	}
	var rec record
	if json.Unmarshal(raw, &rec) != nil || rec.Name != name || rec.Version != version || rec.Build != build {
		return "", false
	}
	return name, true
}

// build writes a subdir's whole repodata.json: stored packages first, then remote members' records, the first of
// each file name winning, without remote records that do not match their file name or name a locally hosted
// package.
func (h *handler) build(ctx context.Context, p *plan, hosted map[string]bool) (*genIndex, error) {
	sections := map[string]*section{"packages": newSection(), "packages.conda": newSection()}
	seen := map[string]bool{}
	slices.SortStableFunc(p.locals, func(a, b localPkg) int {
		if a.src != b.src {
			return a.src - b.src
		}
		return strings.Compare(a.file, b.file)
	})
	for _, l := range p.locals {
		if !seen[l.file] {
			seen[l.file] = true
			sections[l.section].addFrom(l.src, l.file, l.record)
		}
	}
	for i, s := range p.sources {
		if !s.remote {
			continue
		}
		rc, err := h.openRepodata(ctx, s.digest, s.size, s.zst)
		if err != nil {
			return nil, err
		}
		err = eachRecord(rc, func(sec, file string, raw json.RawMessage) error {
			if seen[file] || sectionOf(file) != sec {
				return nil
			}
			if name, ok := matches(file, raw); !ok || hosted[name] {
				return nil
			}
			seen[file] = true
			sections[sec].addFrom(i, file, raw)
			return nil
		})
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("the repodata.json of %s: %w", s.path[len(s.path)-1].Name, err)
		}
	}
	g, err := assemble(p.subdir, sections)
	if err != nil {
		return nil, err
	}
	g.sources = p.sources
	g.runs = map[string][]run{"packages": sections["packages"].runs, "packages.conda": sections["packages.conda"].runs}
	return g, nil
}

// assemble writes the document around its sections.
func assemble(subdir string, sections map[string]*section) (*genIndex, error) {
	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	plain := sha256.New()
	cw := &counter{}
	w := io.MultiWriter(zw, plain, cw)
	info, _ := json.Marshal(map[string]string{"subdir": subdir})
	_, _ = io.WriteString(w, `{"info":`)
	_, _ = w.Write(info)
	_, _ = io.WriteString(w, `,"packages":{`)
	for i, name := range []string{"packages", "packages.conda"} {
		if i == 1 {
			_, _ = io.WriteString(w, `},"packages.conda":{`)
		}
		s := sections[name]
		if err := s.zw.Close(); err != nil {
			return nil, err
		}
		d, err := zstd.NewReader(&s.buf)
		if err != nil {
			return nil, err
		}
		_, err = io.Copy(w, d)
		d.Close()
		if err != nil {
			return nil, err
		}
	}
	_, _ = io.WriteString(w, `},"removed":[],"repodata_version":1}`)
	if err := zw.Close(); err != nil {
		return nil, err
	}
	return &genIndex{zst: out.Bytes(), plainSum: hex.EncodeToString(plain.Sum(nil)), plainSize: cw.n}, nil
}

type counter struct{ n int64 }

func (c *counter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// index serves a subdir's index files: passed through from the upstream for a remote, generated otherwise
// (repodata.json, also as current_repodata.json, and their zstd forms).
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository, subdir, file string) {
	if !subdirRE.MatchString(subdir) {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.authorizeRead(r, rp); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.remoteIndexServe(w, r, rp, subdir+"/"+file)
		return
	}
	if file == "repodata.json.bz2" {
		h.fail(w, fmt.Errorf("%w: local and virtual channels serve repodata.json and repodata.json.zst", httpx.ErrNotFound))
		return
	}
	g, err := h.generate(r, rp, subdir)
	if err != nil {
		h.fail(w, err)
		return
	}
	if strings.HasSuffix(file, ".zst") {
		serveBody(w, r, "application/zstd", etagOf(g.zst), int64(len(g.zst)), func(w io.Writer) error {
			_, err := w.Write(g.zst)
			return err
		})
		return
	}
	serveBody(w, r, "application/json", g.plainSum[:32], g.plainSize, func(w io.Writer) error {
		d, err := zstd.NewReader(bytes.NewReader(g.zst))
		if err != nil {
			return err
		}
		defer d.Close()
		_, err = io.Copy(w, d)
		return err
	})
}

func etagOf(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:16])
}

// serveBody serves a generated document with an ETag, answering revalidations with 304.
func serveBody(w http.ResponseWriter, r *http.Request, ct, tag string, size int64, write func(io.Writer) error) {
	etag := `"` + tag + `"`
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
	hd.Set("Content-Type", ct)
	hd.Set("Content-Length", strconv.FormatInt(size, 10))
	if r.Method != http.MethodHead {
		_ = write(w)
	}
}
