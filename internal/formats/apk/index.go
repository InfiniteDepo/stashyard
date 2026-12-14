// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"bytes"
	"cmp"
	"context"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"hash"
	"maps"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// keptIndexes is how many generated indexes the handler keeps in memory.
	keptIndexes = 16
	// filteredTTL is how long an index generated for a caller who may not read everything is kept: its contents
	// depend on permissions, which may change.
	filteredTTL = time.Minute
)

// genIndex is a generated, signed APKINDEX.tar.gz.
type genIndex struct {
	body    []byte
	order   int
	expires time.Time // zero: kept until evicted
}

// localPkg is a stored package of a directory, with the repositories above it that filter by file.
type localPkg struct {
	path  string
	entry entry
}

// remoteSrc is a remote member's index for the directory, and the repositories down to it that filter by file.
type remoteSrc struct {
	rp    *repo.Repository
	index []byte
	chain []*repo.Repository
}

// plan is what an index is generated from, for one caller.
type plan struct {
	locals   []localPkg
	remotes  []remoteSrc
	inputs   hash.Hash
	filtered bool
}

// collect adds rp's part of a directory's index to the plan: stored packages the caller may read (the
// directory's architecture and noarch), and remote members' indexes.
func (h *handler) collect(r *http.Request, rp *repo.Repository, dir string, depth int, chain []*repo.Repository, p *plan) error {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
		p.filtered = true
	}
	fmt.Fprintf(p.inputs, "repo %d %s\n", rp.ID, rp.Kind)
	switch rp.Kind {
	case repo.Local:
		segs := strings.Split(dir, "/")
		noarch := segs[0] + "/" + segs[1] + "/noarch"
		for _, d := range []string{dir, noarch} {
			if d == noarch && segs[2] == "noarch" {
				continue
			}
			page, err := h.listDir(ctx, rp, d)
			if err != nil {
				return err
			}
		pkgs:
			for _, a := range page {
				var m meta
				if json.Unmarshal(a.Metadata, &m) != nil || m.Entry.get("P") == "" {
					continue
				}
				file := a.Path[strings.LastIndex(a.Path, "/")+1:]
				for _, x := range chain {
					if h.svc.Auth.Authorize(r, x, dir+"/"+file, auth.Read) != nil {
						continue pkgs
					}
				}
				p.locals = append(p.locals, localPkg{path: a.Path, entry: m.Entry})
				fmt.Fprintf(p.inputs, "%s %s %s\n", a.Path, a.Digest, a.Metadata)
			}
		}
	case repo.Remote:
		a, c, err := h.remoteIndex(ctx, rp, dir)
		if isNotFound(err) {
			return nil // the upstream has no such directory
		}
		if err != nil {
			return err
		}
		if err := h.canResign(ctx, rp); err != nil {
			return err
		}
		p.remotes = append(p.remotes, remoteSrc{rp: rp, index: c.index, chain: chain})
		fmt.Fprintf(p.inputs, "index %s\n", a.Digest)
	case repo.Virtual:
		members, err := h.members(r, rp, depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.collect(r, m, dir, depth+1, chain, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// generate returns a local or virtual repository's index for a directory as the caller may see it: generated, or
// kept from an earlier request with the same inputs.
func (h *handler) generate(r *http.Request, rp *repo.Repository, dir string) ([]byte, error) {
	ctx := r.Context()
	k, err := h.signingKey(ctx, rp)
	if err != nil {
		return nil, err
	}
	p := &plan{inputs: sha256.New()}
	fmt.Fprintf(p.inputs, "%d %s %s\n", rp.ID, rp.Name, dir)
	if err := h.collect(r, rp, dir, 0, nil, p); err != nil {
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
	gi := h.indexes[key]
	if gi != nil && !gi.expires.IsZero() && time.Now().After(gi.expires) {
		delete(h.indexes, key)
		gi = nil
	}
	h.mu.Unlock()
	if gi != nil {
		return gi.body, nil
	}
	v, err, _ := h.building.Do(key, func() (any, error) {
		body, err := h.build(r, rp, dir, p, hosted, k)
		if err != nil {
			return nil, err
		}
		gi := &genIndex{body: body}
		if p.filtered {
			gi.expires = time.Now().Add(filteredTTL)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		gi.order = h.seq
		if len(h.indexes) >= keptIndexes { // forget the oldest
			oldest := ""
			for k, old := range h.indexes {
				if oldest == "" || old.order < h.indexes[oldest].order {
					oldest = k
				}
			}
			delete(h.indexes, oldest)
		}
		h.indexes[key] = gi
		return gi, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*genIndex).body, nil
}

// build writes a directory's APKINDEX (stored packages first, then remote members' entries, the first of each
// name and version winning, without remote packages named, or providing, a locally hosted name) and signs it.
func (h *handler) build(r *http.Request, rp *repo.Repository, dir string, p *plan, hosted map[string]bool, k *rsa.PrivateKey) ([]byte, error) {
	// The directory's own architecture before noarch, as resolve serves it, so that a name and version in both
	// is listed with the checksum of the file served.
	isNoarch := func(l localPkg) int {
		if strings.Contains(l.path, "/noarch/") {
			return 1
		}
		return 0
	}
	slices.SortStableFunc(p.locals, func(a, b localPkg) int {
		return cmp.Or(cmp.Compare(a.entry.get("P"), b.entry.get("P")), cmp.Compare(a.entry.get("V"), b.entry.get("V")),
			cmp.Compare(isNoarch(a), isNoarch(b)), cmp.Compare(a.path, b.path))
	})
	var idx bytes.Buffer
	seen := map[string]bool{}
	for _, l := range p.locals {
		key := l.entry.get("P") + "\x00" + l.entry.get("V")
		if !seen[key] {
			seen[key] = true
			l.entry.write(&idx)
		}
	}
	for _, s := range p.remotes {
		err := readIndex(bytes.NewReader(s.index), func(e entry) error {
			n, v := e.get("P"), e.get("V")
			if !nameRE.MatchString(n) || !versionRE.MatchString(v) || seen[n+"\x00"+v] {
				return nil
			}
			for _, name := range claimedNames(e) {
				if hosted[name] {
					return nil
				}
			}
			for _, x := range s.chain {
				if h.svc.Auth.Authorize(r, x, dir+"/"+fileName(n, v), auth.Read) != nil {
					return nil
				}
			}
			seen[n+"\x00"+v] = true
			e.write(&idx)
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("the index of %s: %w", s.rp.Name, err)
		}
	}
	return signIndex(k, keyName(rp), "Stashyard "+signedName(rp)+" "+dir, idx.Bytes())
}

// index serves a directory's APKINDEX.tar.gz: passed through from the upstream for a remote, generated otherwise.
func (h *handler) index(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir string) {
	if artifact.ValidatePath(dir) != nil || strings.HasPrefix(dir, dirMeta+"/") || dir == dirMeta {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.remoteIndexServe(w, r, rp, dir)
		return
	}
	segs := strings.Split(dir, "/")
	if len(segs) != 3 || !segRE.MatchString(segs[0]) || !segRE.MatchString(segs[1]) || !archRE.MatchString(segs[2]) {
		h.fail(w, fmt.Errorf("%w: indexes are at <branch>/<component>/<arch>/APKINDEX.tar.gz", httpx.ErrNotFound))
		return
	}
	b, err := h.generate(r, rp, dir)
	if err != nil {
		h.fail(w, err)
		return
	}
	serveDoc(w, r, b, "application/gzip")
}

// serveDoc serves a generated document with an ETag, answering revalidations with 304.
func serveDoc(w http.ResponseWriter, r *http.Request, b []byte, ct string) {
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
	hd.Set("Content-Type", ct)
	hd.Set("Content-Length", strconv.Itoa(len(b)))
	if r.Method != http.MethodHead {
		_, _ = w.Write(b) // #nosec G705 -- indexes and keys served with their own types and nosniff
	}
}

// listDir returns the packages stored directly in a directory.
func (h *handler) listDir(ctx context.Context, rp *repo.Repository, dir string) ([]*artifact.Artifact, error) {
	var out []*artifact.Artifact
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, rp.ID, dir+"/", after, 1000)
		if err != nil {
			return nil, err
		}
		for _, a := range page {
			if rest := strings.TrimPrefix(a.Path, dir+"/"); !strings.Contains(rest, "/") && strings.HasSuffix(rest, ".apk") {
				out = append(out, a)
			}
		}
		if len(page) < 1000 {
			return out, nil
		}
		after = page[len(page)-1].Path
	}
}
