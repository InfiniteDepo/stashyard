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
	// keptIndexesGen is how many generated repodata.json the handler keeps in memory (zstd-compressed).
	keptIndexesGen = 8
	// filteredTTL is how long a repodata.json generated for a caller who may not read everything is kept.
	filteredTTL = time.Minute
)

// genIndex is a generated repodata.json, kept zstd-compressed, with the plain document's checksum and size.
type genIndex struct {
	zst       []byte
	plainSum  string
	plainSize int64
	order     int
	expires   time.Time
}

// localPkg is a stored package of a subdir and its record.
type localPkg struct {
	file, section string
	record        json.RawMessage
}

// remoteSrc is a remote member of a subdir, and the repositories down to it that filter by path.
type remoteSrc struct {
	rp    *repo.Repository
	chain []*repo.Repository
}

type plan struct {
	locals   []localPkg
	remotes  []remoteSrc
	inputs   hash.Hash
	filtered bool
}

func sectionOf(file string) string {
	if strings.HasSuffix(file, ".conda") {
		return "packages.conda"
	}
	return "packages"
}

// collect adds rp's part of a subdir's repodata to the plan.
func (h *handler) collect(r *http.Request, rp *repo.Repository, subdir string, depth int, chain []*repo.Repository, p *plan) error {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
		p.filtered = true
	}
	fmt.Fprintf(p.inputs, "repo %d %s\n", rp.ID, rp.Kind)
	switch rp.Kind {
	case repo.Local:
		after := ""
		for {
			page, err := h.svc.Artifacts.List(ctx, rp.ID, subdir+"/", after, 1000)
			if err != nil {
				return err
			}
		pkgs:
			for _, a := range page {
				file := strings.TrimPrefix(a.Path, subdir+"/")
				if strings.Contains(file, "/") || extOf(file) == "" {
					continue
				}
				var m meta
				if json.Unmarshal(a.Metadata, &m) != nil || m.Record == nil {
					continue
				}
				for _, x := range chain {
					if h.svc.Auth.Authorize(r, x, a.Path, auth.Read) != nil {
						continue pkgs
					}
				}
				rec, err := json.Marshal(m.Record)
				if err != nil {
					return err
				}
				p.locals = append(p.locals, localPkg{file: file, section: sectionOf(file), record: rec})
				fmt.Fprintf(p.inputs, "%s %s\n", a.Path, a.Digest)
			}
			if len(page) < 1000 {
				break
			}
			after = page[len(page)-1].Path
		}
	case repo.Remote:
		rc, digest, err := h.upstreamRepodata(ctx, rp, subdir)
		if isNotFound(err) {
			return nil // the upstream has no such subdir
		}
		if err != nil {
			return err
		}
		_ = rc.Close()
		p.remotes = append(p.remotes, remoteSrc{rp: rp, chain: chain})
		fmt.Fprintf(p.inputs, "repodata %s\n", digest)
	case repo.Virtual:
		members, err := h.members(r, rp, depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.collect(r, m, subdir, depth+1, chain, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// generate returns a local or virtual repository's repodata.json for a subdir as the caller may see it.
func (h *handler) generate(r *http.Request, rp *repo.Repository, subdir string) (*genIndex, error) {
	ctx := r.Context()
	p := &plan{inputs: sha256.New()}
	fmt.Fprintf(p.inputs, "%d %s %s\n", rp.ID, rp.Name, subdir)
	if err := h.collect(r, rp, subdir, 0, nil, p); err != nil {
		return nil, err
	}
	hosted := map[string]bool{}
	if rp.Kind == repo.Virtual && len(p.remotes) > 0 {
		if err := h.localNames(ctx, h.allMembers(ctx, rp), hosted, 1); err != nil {
			return nil, err
		}
		fmt.Fprintf(p.inputs, "hosted %s\n", strings.Join(slices.Sorted(maps.Keys(hosted)), " "))
	}
	key := hex.EncodeToString(p.inputs.Sum(nil))
	if p.filtered {
		key += "\x00" + h.svc.Auth.Actor(r)
	}
	h.mu.Lock()
	g := h.gens[key]
	if g != nil && !g.expires.IsZero() && time.Now().After(g.expires) {
		delete(h.gens, key)
		g = nil
	}
	h.mu.Unlock()
	if g != nil {
		return g, nil
	}
	v, err, _ := h.building.Do("gen\x00"+key, func() (any, error) {
		g, err := h.build(r, subdir, p, hosted)
		if err != nil {
			return nil, err
		}
		if p.filtered {
			g.expires = time.Now().Add(filteredTTL)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		g.order = h.seq
		if len(h.gens) >= keptIndexesGen {
			oldest := ""
			for k, old := range h.gens {
				if oldest == "" || old.order < h.gens[oldest].order {
					oldest = k
				}
			}
			delete(h.gens, oldest)
		}
		h.gens[key] = g
		return g, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*genIndex), nil
}

// section is one of repodata.json's package objects being written, zstd-compressed (a virtual repository over
// conda-forge writes hundreds of MiB of records).
type section struct {
	buf   bytes.Buffer
	zw    *zstd.Encoder
	first bool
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

// build writes a subdir's repodata.json: stored packages first, then remote members' records, the first of each
// file name winning, without remote packages named as a locally hosted package.
func (h *handler) build(r *http.Request, subdir string, p *plan, hosted map[string]bool) (*genIndex, error) {
	ctx := context.WithoutCancel(r.Context())
	sections := map[string]*section{"packages": newSection(), "packages.conda": newSection()}
	seen := map[string]bool{}
	slices.SortFunc(p.locals, func(a, b localPkg) int { return strings.Compare(a.file, b.file) })
	for _, l := range p.locals {
		if !seen[l.file] {
			seen[l.file] = true
			sections[l.section].add(l.file, l.record)
		}
	}
	for _, s := range p.remotes {
		rc, _, err := h.upstreamRepodata(ctx, s.rp, subdir)
		if err != nil {
			return nil, err
		}
		err = eachRecord(rc, func(sec, file string, raw json.RawMessage) error {
			name, _, _, ext, ok := splitFile(file)
			if !ok || seen[file] || hosted[name] || sectionOf(file) != sec || ext == "" {
				return nil
			}
			for _, x := range s.chain {
				if h.svc.Auth.Authorize(r, x, subdir+"/"+file, auth.Read) != nil {
					return nil
				}
			}
			seen[file] = true
			sections[sec].add(file, raw)
			return nil
		})
		_ = rc.Close()
		if err != nil {
			return nil, fmt.Errorf("the repodata.json of %s: %w", s.rp.Name, err)
		}
	}

	var out bytes.Buffer
	zw, err := zstd.NewWriter(&out, zstd.WithEncoderLevel(zstd.SpeedDefault))
	if err != nil {
		return nil, err
	}
	plain := sha256.New()
	cw := &counter{}
	w := io.MultiWriter(zw, plain, cw)
	info, _ := json.Marshal(map[string]string{"subdir": subdir})
	_, _ = io.WriteString(w, `{"info":`+string(info)+`,"packages":{`)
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
