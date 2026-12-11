// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"cmp"
	"compress/gzip"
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

	"github.com/ProtonMail/go-crypto/openpgp"

	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// keptRepos is how many generated metadata sets the handler keeps in memory.
	keptRepos = 8
	// filteredTTL is how long metadata generated for a caller who may not read everything is kept: its contents
	// depend on permissions, which may change.
	filteredTTL = time.Minute
)

// genRepo is a directory's generated metadata: repodata files by name (repomd.xml and its signature included).
type genRepo struct {
	files   map[string][]byte
	scope   string // repository, directory and (if filtered) caller: older sets of a scope still serve their files
	order   int
	expires time.Time // zero: kept until evicted
}

// remoteSrc is a remote member's metadata for the directory, and the repositories down to it that filter by path.
type remoteSrc struct {
	rp    *repo.Repository
	up    *upstreamRepo
	chain []*repo.Repository
}

// plan is what a directory's metadata is generated from, for one caller.
type plan struct {
	locals   []*local
	remotes  []remoteSrc
	inputs   hash.Hash
	filtered bool
}

// collect adds rp's part of a directory's metadata to the plan: stored packages below the directory the caller
// may read, and remote members' metadata of the directory.
func (h *handler) collect(r *http.Request, rp *repo.Repository, dir string, depth int, chain []*repo.Repository, p *plan) error {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
		p.filtered = true
	}
	fmt.Fprintf(p.inputs, "repo %d %s\n", rp.ID, rp.Kind)
	switch rp.Kind {
	case repo.Local:
		prefix := ""
		if dir != "" {
			prefix = dir + "/"
		}
		after := ""
		for {
			page, err := h.svc.Artifacts.List(ctx, rp.ID, prefix, after, 1000)
			if err != nil {
				return err
			}
		pkgs:
			for _, a := range page {
				if !strings.HasSuffix(a.Path, ".rpm") || !packagePath(a.Path) {
					continue
				}
				var m pkgMeta
				if json.Unmarshal(a.Metadata, &m) != nil || m.Name == "" {
					continue
				}
				for _, x := range chain {
					if h.svc.Auth.Authorize(r, x, a.Path, auth.Read) != nil {
						continue pkgs
					}
				}
				p.locals = append(p.locals, &local{meta: &m, pkgid: strings.TrimPrefix(a.Digest, "sha256:"), size: a.Size,
					href: strings.TrimPrefix(a.Path, prefix), mtime: a.UpdatedAt.Unix(), digest: a.Digest})
				fmt.Fprintf(p.inputs, "%s %s %d\n", a.Path, a.Digest, a.UpdatedAt.Unix())
			}
			if len(page) < 1000 {
				break
			}
			after = page[len(page)-1].Path
		}
	case repo.Remote:
		up, err := h.remoteRepomd(ctx, rp, dir)
		if isNotFound(err) {
			return nil // the upstream has no such directory
		}
		if err != nil {
			return err
		}
		if err := h.canResign(ctx, rp); err != nil {
			return err
		}
		p.remotes = append(p.remotes, remoteSrc{rp: rp, up: up, chain: chain})
		fmt.Fprintf(p.inputs, "repomd %s\n", up.repomd.Digest)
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

// generate returns a local or virtual repository's metadata for a directory as the caller may see it: generated,
// or kept from an earlier request with the same inputs.
func (h *handler) generate(r *http.Request, rp *repo.Repository, dir string) (*genRepo, error) {
	ctx := r.Context()
	e, err := h.signingKey(rp)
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
	scope := strconv.FormatInt(rp.ID, 10) + "\x00" + dir
	key := hex.EncodeToString(p.inputs.Sum(nil))
	if p.filtered {
		scope += "\x00" + h.svc.Auth.Actor(r)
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
		files, err := h.build(r, rp, dir, p, hosted, e)
		if err != nil {
			return nil, err
		}
		g := &genRepo{files: files, scope: scope}
		if p.filtered {
			g.expires = time.Now().Add(filteredTTL)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		g.order = h.seq
		if len(h.gens) >= keptRepos {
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
	return v.(*genRepo), nil
}

// nevra identifies a package for de-duplication.
func nevra(name, epoch, ver, rel, arch string) string {
	if epoch == "" {
		epoch = "0"
	}
	return name + "\x00" + epoch + "\x00" + ver + "\x00" + rel + "\x00" + arch
}

// keptSet is, per remote source, the package ids its merged metadata keeps.
type keptSet []map[string]bool

// build writes a directory's primary, filelists and other metadata (stored packages first, then remote members'
// packages, the first of each name, epoch, version, release and architecture winning, without remote packages
// named, or providing, a locally hosted name), a remote member's module metadata, and the signed repomd.xml.
func (h *handler) build(r *http.Request, rp *repo.Repository, dir string, p *plan, hosted map[string]bool, e *openpgp.Entity) (map[string][]byte, error) {
	ctx := context.WithoutCancel(r.Context())
	slices.SortStableFunc(p.locals, func(a, b *local) int {
		return cmp.Or(cmp.Compare(a.meta.Name, b.meta.Name), cmp.Compare(a.meta.Version, b.meta.Version),
			cmp.Compare(a.meta.Release, b.meta.Release), cmp.Compare(a.meta.Arch, b.meta.Arch), cmp.Compare(a.href, b.href))
	})
	seen := map[string]bool{}
	var locals []*local
	newest := int64(0)
	for _, l := range p.locals {
		m := l.meta
		k := nevra(m.Name, m.Epoch, m.Version, m.Release, m.Arch)
		if seen[k] {
			continue
		}
		seen[k] = true
		locals = append(locals, l)
		newest = max(newest, l.mtime)
	}

	// First pass over the remote members' primary metadata: which packages to keep.
	kept := make(keptSet, len(p.remotes))
	count := len(locals)
	for i, s := range p.remotes {
		kept[i] = map[string]bool{}
		for _, d := range s.up.md.Data {
			newest = max(newest, d.Timestamp)
		}
		err := h.eachUpstream(ctx, s, dir, "primary", func(rc io.Reader) error {
			return eachPackage(rc, func(u *upstreamPkg) error {
				k := nevra(u.Name, u.Version.Epoch, u.Version.Ver, u.Version.Rel, u.Arch)
				href := u.Location.Href
				if seen[k] || u.Location.Base != "" || href == "" || strings.HasPrefix(href, "/") || strings.Contains(href, "..") ||
					strings.Contains(href, "://") || !packagePath(join(dir, href)) {
					return nil
				}
				for _, n := range u.names() {
					if hosted[n] {
						return nil
					}
				}
				for _, x := range s.chain {
					if h.svc.Auth.Authorize(r, x, join(dir, href), auth.Read) != nil {
						return nil
					}
				}
				seen[k] = true
				kept[i][strings.TrimSpace(u.Checksum.Value)] = true
				count++
				return nil
			})
		})
		if err != nil {
			return nil, fmt.Errorf("the primary metadata of %s: %w", s.rp.Name, err)
		}
	}
	if newest == 0 {
		newest = rp.CreatedAt.Unix()
	}

	files := map[string][]byte{}
	var data []string
	add := func(typ, name string, body []byte, openSum string, openSize int64) {
		sum := sha256.Sum256(body)
		hexSum := hex.EncodeToString(sum[:])
		file := hexSum + "-" + name
		files[file] = body
		var b strings.Builder
		b.WriteString(`  <data type="` + typ + `">` + "\n")
		b.WriteString(`    <checksum type="sha256">` + hexSum + "</checksum>\n")
		b.WriteString(`    <open-checksum type="sha256">` + openSum + "</open-checksum>\n")
		b.WriteString(`    <location href="repodata/` + file + `"/>` + "\n")
		b.WriteString("    <timestamp>" + strconv.FormatInt(newest, 10) + "</timestamp>\n")
		b.WriteString("    <size>" + strconv.Itoa(len(body)) + "</size>\n")
		b.WriteString("    <open-size>" + strconv.FormatInt(openSize, 10) + "</open-size>\n  </data>\n")
		data = append(data, b.String())
	}

	type doc struct {
		typ, name, root, close string
		local                  func(*local, *bytes.Buffer)
		remote                 func(int, io.Reader, io.Writer) error
	}
	docs := []doc{
		{"primary", "primary.xml.gz", primaryRoot(count), "</metadata>\n", (*local).writePrimary,
			func(i int, rc io.Reader, w io.Writer) error {
				return eachPackage(rc, func(u *upstreamPkg) error {
					if !kept[i][strings.TrimSpace(u.Checksum.Value)] {
						return nil
					}
					_, err := fmt.Fprintf(w, "<package type=\"rpm\">%s</package>\n", u.Inner)
					return err
				})
			}},
		{"filelists", "filelists.xml.gz", filelistsRoot(count), "</filelists>\n", (*local).writeFilelists, refCopier(kept)},
		{"other", "other.xml.gz", otherRoot(count), "</otherdata>\n", (*local).writeOther, refCopier(kept)},
	}
	for _, d := range docs {
		var gz bytes.Buffer
		zw := gzip.NewWriter(&gz)
		open := sha256.New()
		cw := &counter{}
		w := io.MultiWriter(zw, open, cw)
		_, _ = io.WriteString(w, d.root)
		var b bytes.Buffer
		for _, l := range locals {
			b.Reset()
			d.local(l, &b)
			_, _ = w.Write(b.Bytes())
		}
		for i, s := range p.remotes {
			err := h.eachUpstream(ctx, s, dir, d.typ, func(rc io.Reader) error { return d.remote(i, rc, w) })
			if err != nil {
				return nil, fmt.Errorf("the %s metadata of %s: %w", d.typ, s.rp.Name, err)
			}
		}
		_, _ = io.WriteString(w, d.close)
		if err := zw.Close(); err != nil {
			return nil, err
		}
		add(d.typ, d.name, gz.Bytes(), hex.EncodeToString(open.Sum(nil)), cw.n)
	}

	// Module metadata (modular repositories such as AppStream) is passed on from remote members, concatenated.
	var modules bytes.Buffer
	zw := gzip.NewWriter(&modules)
	open, cw := sha256.New(), &counter{}
	hasModules := false
	for _, s := range p.remotes {
		err := h.eachUpstream(ctx, s, dir, "modules", func(rc io.Reader) error {
			hasModules = true
			_, err := io.Copy(io.MultiWriter(zw, open, cw), rc)
			return err
		})
		if err != nil {
			return nil, fmt.Errorf("the module metadata of %s: %w", s.rp.Name, err)
		}
	}
	if err := zw.Close(); err != nil {
		return nil, err
	}
	if hasModules {
		add("modules", "modules.yaml.gz", modules.Bytes(), hex.EncodeToString(open.Sum(nil)), cw.n)
	}

	repomdDoc := xmlHeader + `<repomd xmlns="` + nsRepo + `" xmlns:rpm="` + nsRPM + `">` + "\n" +
		"  <revision>" + strconv.FormatInt(newest, 10) + "</revision>\n" + strings.Join(data, "") + "</repomd>\n"
	// Signed at the metadata's time, but never before the key exists (upstream metadata may be older).
	sig, err := signRepomd(e, []byte(repomdDoc), time.Unix(max(newest, e.PrimaryKey.CreationTime.Unix()), 0))
	if err != nil {
		return nil, err
	}
	files["repomd.xml"] = []byte(repomdDoc)
	files["repomd.xml.asc"] = sig
	return files, nil
}

// refCopier copies the kept packages' filelists.xml or other.xml entries of a remote source.
func refCopier(kept keptSet) func(int, io.Reader, io.Writer) error {
	return func(i int, rc io.Reader, w io.Writer) error {
		return eachPackage(rc, func(p *pkgRef) error {
			if !kept[i][p.Pkgid] {
				return nil
			}
			_, err := fmt.Fprintf(w, "<package%s%s%s>%s</package>\n", attr("pkgid", p.Pkgid), attr("name", p.Name), attr("arch", p.Arch), p.Inner)
			return err
		})
	}
}

// eachUpstream opens a remote source's metadata of a type, unpacked, for fn (nothing if the upstream has none).
func (h *handler) eachUpstream(ctx context.Context, s remoteSrc, dir, typ string, fn func(io.Reader) error) error {
	rc, _, err := h.openMetadata(ctx, s.rp, dir, s.up, typ)
	if err != nil || rc == nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	return fn(rc)
}

type counter struct{ n int64 }

func (c *counter) Write(p []byte) (int, error) { c.n += int64(len(p)); return len(p), nil }

// repodata serves a directory's metadata: passed through from the upstream for a remote, generated otherwise.
func (h *handler) repodata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir, name string) {
	if !validDir(dir) || name == "" {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.remoteRepodata(w, r, rp, dir, name)
		return
	}
	if name == "repomd.xml.key" {
		e, err := h.signingKey(rp)
		if err != nil {
			h.fail(w, err)
			return
		}
		b, err := armoredKey(e)
		if err != nil {
			h.fail(w, err)
			return
		}
		serveDoc(w, r, b, "application/pgp-keys")
		return
	}
	g, err := h.generate(r, rp, dir)
	if err != nil {
		h.fail(w, err)
		return
	}
	b, ok := g.files[name]
	if !ok && name != "repomd.xml" && name != "repomd.xml.asc" {
		// A file of an earlier set (a client that read repomd.xml before the metadata changed): files are named
		// by their checksum.
		h.mu.Lock()
		for _, old := range h.gens {
			if old.scope == g.scope {
				if b, ok = old.files[name]; ok {
					break
				}
			}
		}
		h.mu.Unlock()
	}
	if !ok {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	serveDoc(w, r, b, contentType(name))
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
		_, _ = w.Write(b) // #nosec G705 -- metadata and keys served with their own types and nosniff
	}
}
