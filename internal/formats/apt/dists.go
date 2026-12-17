// SPDX-License-Identifier: Apache-2.0

package apt

import (
	"bytes"
	"cmp"
	"compress/gzip"
	"context"
	"crypto/md5" // #nosec G501 -- Release files list MD5 sums for old apt versions; SHA-256 is what apt checks
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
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
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/repo"
	"github.com/infinitedepo/stashyard/internal/unpack"
)

const (
	// keptDists is how many generated distributions the handler keeps in memory.
	keptDists = 8
	// filteredTTL is how long a distribution generated for a caller who may not read everything is kept: its
	// contents depend on permissions, which may change.
	filteredTTL = time.Minute
	// maxPackages caps an upstream Packages file, unpacked.
	maxPackages = 1 << 30
)

// defaultArches are the architectures a generated distribution always has, besides those of its packages.
var defaultArches = []string{"amd64", "arm64"}

// distFiles is a generated distribution: its release files and package indexes, by path below dists/<dist>/.
type distFiles struct {
	files   map[string][]byte
	order   int
	expires time.Time // zero: kept until evicted
}

// localPkg is a stored package in a distribution, as its Packages stanza.
type localPkg struct {
	comp, arch, name, version string
	stanza                    paragraph
}

// remoteSrc is a remote member's distribution: its verified Release, and the repositories down to it whose
// permissions filter its stanzas by file (none if the caller may read everything in them).
type remoteSrc struct {
	rp    *repo.Repository
	rel   *releaseFile
	chain []*repo.Repository
}

// plan is what a distribution is generated from, for one caller.
type plan struct {
	locals   []localPkg
	remotes  []remoteSrc
	inputs   hash.Hash
	date     time.Time
	filtered bool
	force    bool // fetch remote members' Releases again
}

// localPackages returns a local repository's stored packages with their metadata.
func (h *handler) localPackages(ctx context.Context, rp *repo.Repository) ([]*artifact.Artifact, []meta, error) {
	var as []*artifact.Artifact
	var ms []meta
	after := ""
	for {
		page, err := h.svc.Artifacts.List(ctx, rp.ID, "pool/", after, 1000)
		if err != nil {
			return nil, nil, err
		}
		for _, a := range page {
			var m meta
			if !strings.HasSuffix(a.Path, ".deb") || json.Unmarshal(a.Metadata, &m) != nil || m.Control.get("Package") == "" {
				continue
			}
			as, ms = append(as, a), append(ms, m)
		}
		if len(page) < 1000 {
			return as, ms, nil
		}
		after = page[len(page)-1].Path
	}
}

// stanzaOf is a stored package's Packages stanza: its control file, then where it is and its sums.
func stanzaOf(a *artifact.Artifact, m meta) paragraph {
	out := paragraph{{"Package", m.Control.get("Package")}}
	for _, f := range m.Control {
		switch strings.ToLower(f.Name) {
		case "package", "filename", "size", "md5sum", "sha1", "sha256", "sha512":
			continue
		}
		out = append(out, f)
	}
	return append(out, field{"Filename", a.Path}, field{"Size", strconv.FormatInt(a.Size, 10)},
		field{"MD5sum", m.MD5}, field{"SHA1", m.SHA1}, field{"SHA256", strings.TrimPrefix(a.Digest, "sha256:")})
}

// localNames adds the names of the packages local repositories among the members (or nested in virtual members)
// host, whatever the caller may read: remote versions of a package hosted locally stay hidden (dependency
// confusion), also from callers who cannot see the local ones.
func (h *handler) localNames(ctx context.Context, members []*repo.Repository, names map[string]bool, depth int) error {
	for _, m := range members {
		switch m.Kind {
		case repo.Local:
			_, ms, err := h.localPackages(ctx, m)
			if err != nil {
				return err
			}
			for _, x := range ms {
				names[x.Control.get("Package")] = true
				// Plain Provides of a local package are names apt resolves to it too (virtual packages).
				for _, alt := range strings.FieldsFunc(x.Control.get("Provides"), func(r rune) bool { return r == ',' || r == '|' }) {
					n, _, _ := strings.Cut(strings.TrimSpace(alt), " ")
					n, _, _ = strings.Cut(n, "(")
					n, _, _ = strings.Cut(n, ":")
					if n != "" {
						names[n] = true
					}
				}
			}
		case repo.Virtual:
			if depth < maxVirtualDepth {
				if err := h.localNames(ctx, h.allMembers(ctx, m), names, depth+1); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// collect adds rp's part of a distribution to the plan: stored packages the caller may read, and remote members'
// releases. chain holds the repositories above rp that filter by file.
func (h *handler) collect(r *http.Request, rp *repo.Repository, dist string, depth int, chain []*repo.Repository, p *plan) error {
	ctx := r.Context()
	if !h.readsEverything(r, rp) {
		chain = append(slices.Clip(chain), rp)
		p.filtered = true
	}
	fmt.Fprintf(p.inputs, "repo %d %s\n", rp.ID, rp.Kind)
	switch rp.Kind {
	case repo.Local:
		as, ms, err := h.localPackages(ctx, rp)
		if err != nil {
			return err
		}
	pkgs:
		for i, a := range as {
			if !slices.Contains(ms[i].Dists, dist) {
				continue
			}
			for _, x := range chain {
				if h.svc.Auth.Authorize(r, x, a.Path, auth.Read) != nil {
					continue pkgs
				}
			}
			c := ms[i].Control
			p.locals = append(p.locals, localPkg{comp: strings.Split(a.Path, "/")[1], arch: c.get("Architecture"),
				name: c.get("Package"), version: c.get("Version"), stanza: stanzaOf(a, ms[i])})
			fmt.Fprintf(p.inputs, "%s %s %s\n", a.Path, a.Digest, a.Metadata)
			if a.UpdatedAt.After(p.date) {
				p.date = a.UpdatedAt
			}
		}
	case repo.Remote:
		rel, err := h.release(ctx, rp, dist, p.force)
		if isNotFound(err) {
			return nil // the upstream has no such distribution
		}
		if err != nil {
			return err
		}
		if err := h.canResign(ctx, rp); err != nil {
			return err
		}
		p.remotes = append(p.remotes, remoteSrc{rp: rp, rel: rel, chain: chain})
		fmt.Fprintf(p.inputs, "release %s\n", rel.digest)
		if rel.date.After(p.date) {
			p.date = rel.date
		}
	case repo.Virtual:
		members, err := h.members(r, rp, depth)
		if err != nil {
			return err
		}
		for _, m := range members {
			if err := h.collect(r, m, dist, depth+1, chain, p); err != nil {
				return err
			}
		}
	}
	return nil
}

// canResign refuses to merge a remote's indexes into a virtual repository's signed release when nothing vouches
// for them: the upstream's signature (a trusted keyring) or, without one, an https upstream.
func (h *handler) canResign(ctx context.Context, rp *repo.Repository) error {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil || keys != nil || strings.HasPrefix(rp.Remote.URL, "https://") {
		return err
	}
	return fmt.Errorf("%w: remote %s is plain http and has no trusted keyring (PUT /apt/%s/trusted.gpg), so a virtual repository will not sign its indexes",
		httpx.ErrBadRequest, rp.Name, rp.Name)
}

// generate returns a local or virtual repository's distribution as the caller may see it: generated, or kept
// from an earlier request with the same inputs. If a remote member's upstream has published since its Release was
// cached (a pinned index file no longer matches), the Releases are fetched again and the plan made once more.
func (h *handler) generate(r *http.Request, rp *repo.Repository, dist string) (*distFiles, error) {
	df, err := h.generateOnce(r, rp, dist, false)
	if errors.Is(err, errStale) {
		df, err = h.generateOnce(r, rp, dist, true)
	}
	return df, err
}

func (h *handler) generateOnce(r *http.Request, rp *repo.Repository, dist string, force bool) (*distFiles, error) {
	ctx := r.Context()
	e, err := h.signingKey(ctx, rp)
	if err != nil {
		return nil, err
	}
	p := &plan{inputs: sha256.New(), force: force}
	fmt.Fprintf(p.inputs, "%d %s %s %s\n", rp.ID, rp.Name, rp.CreatedAt.UTC().Format(time.RFC3339Nano), dist)
	if err := h.collect(r, rp, dist, 0, nil, p); err != nil {
		return nil, err
	}
	hosted := map[string]bool{}
	if rp.Kind == repo.Virtual && len(p.remotes) > 0 {
		if err := h.localNames(ctx, h.allMembers(ctx, rp), hosted, 1); err != nil {
			return nil, err
		}
		names := slices.Sorted(maps.Keys(hosted))
		fmt.Fprintf(p.inputs, "hosted %s\n", strings.Join(names, " "))
	}
	inputs, view := hex.EncodeToString(p.inputs.Sum(nil)), ""
	if p.filtered {
		view = "\x00" + h.svc.Auth.Actor(r)
	}
	if p.date, err = h.distDate(ctx, rp, dist, p.filtered, inputs, p.date); err != nil {
		return nil, err
	}
	key := inputs + view + "\x00" + p.date.Format(time.RFC3339)
	h.mu.Lock()
	df := h.dists[key]
	if df != nil && !df.expires.IsZero() && time.Now().After(df.expires) {
		delete(h.dists, key)
		df = nil
	}
	h.mu.Unlock()
	if df != nil {
		return df, nil
	}
	v, err, _ := h.building.Do(key, func() (any, error) {
		files, err := h.build(r, rp, dist, p, hosted, e)
		if err != nil {
			return nil, err
		}
		df := &distFiles{files: files}
		if p.filtered {
			df.expires = time.Now().Add(filteredTTL)
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		df.order = h.seq
		if len(h.dists) >= keptDists { // forget the oldest
			oldest := ""
			for k, old := range h.dists {
				if oldest == "" || old.order < h.dists[oldest].order {
					oldest = k
				}
			}
			delete(h.dists, oldest)
		}
		h.dists[key] = df
		return df, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*distFiles), nil
}

// distState is a distribution's last unfiltered inputs and Release date, stored at _apt/dates/<dist>.json.
type distState struct {
	Inputs string    `json:"inputs"`
	Date   time.Time `json:"date"`
}

// distDate returns a distribution's Release date. It never goes back (after a delete, or a member removed from a
// virtual repository), which would make apt keep a stale index, and never passes the current time, which apt
// refuses ("not valid yet"). It is stored in the database, so every node uses the same date:
//
//   - the full view (a caller who reads everything) keeps the stored date while its inputs stay the same, and
//     otherwise takes the current time, or the stored date if that is not earlier;
//   - a filtered view takes the stored date, or its newest input if later (up to the current time), which then
//     becomes the stored date, so that no view's date goes back. Filtered views store nothing of their own.
func (h *handler) distDate(ctx context.Context, rp *repo.Repository, dist string, filtered bool, inputs string, newest time.Time) (time.Time, error) {
	p := dirMeta + "/dates/" + dist + ".json"
	read := func() (distState, bool, error) {
		var st distState
		a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return st, false, nil
		}
		if err != nil {
			return st, false, err
		}
		b, err := h.readArtifact(ctx, a, 1<<16)
		if err != nil {
			return st, false, err
		}
		return st, json.Unmarshal(b, &st) == nil, nil
	}
	created := rp.CreatedAt.UTC().Truncate(time.Second) // a signature cannot predate its key
	if rp.IsReplica() {
		ss, _, err := h.replicaSeed(ctx, rp)
		if err != nil {
			return time.Time{}, err
		}
		created = ss.CreatedAt.UTC().Truncate(time.Second)
	}
	// want is the date this view should have, given the stored state; write reports whether to store it.
	want := func(st distState, ok bool) (time.Time, distState, bool) {
		now := time.Now().UTC().Truncate(time.Second)
		if !filtered {
			if ok && st.Inputs == inputs {
				return st.Date, st, false
			}
			d := now
			if ok && st.Date.After(d) {
				d = st.Date
			}
			return maxTime(d, created), distState{Inputs: inputs, Date: maxTime(d, created)}, true
		}
		d := maxTime(st.Date, minTime(newest.UTC().Truncate(time.Second), now), created)
		return d, distState{Inputs: st.Inputs, Date: d}, !ok || d.After(st.Date)
	}
	st, ok, err := read()
	if err != nil {
		return time.Time{}, err
	}
	d, _, write := want(st, ok)
	if rp.IsReplica() {
		// A replica writes no dates of its own: its home's replicate to it, so both sign the same Release. Until the
		// home has stored one, the date is the replica's own.
		if ok && !filtered {
			return maxTime(st.Date, created), nil
		}
		return d, nil
	}
	if !write {
		return d, nil
	}
	err = h.svc.Lock(ctx, func(ctx context.Context) error {
		st, ok, err := read()
		if err != nil {
			return err
		}
		var next distState
		if d, next, write = want(st, ok); !write {
			return nil
		}
		b, err := json.Marshal(next)
		if err != nil {
			return err
		}
		upl, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
		if err != nil {
			return err
		}
		defer upl.Discard(ctx)
		_, err = h.svc.Artifacts.Put(ctx, rp.ID, p, upl, artifact.PutOptions{ContentType: "application/json", Overwrite: true})
		return err
	}, Name, "date", rp.Name, dist)
	return d, err
}

func maxTime(ts ...time.Time) time.Time {
	out := ts[0]
	for _, t := range ts[1:] {
		if t.After(out) {
			out = t
		}
	}
	return out
}

func minTime(a, b time.Time) time.Time {
	if a.Before(b) {
		return a
	}
	return b
}

func fieldList(p paragraph, name string) []string {
	var out []string
	for _, s := range strings.Fields(p.get(name)) {
		if distRE.MatchString(s) {
			out = append(out, s)
		}
	}
	return out
}

// build writes a distribution's package indexes (Packages.gz per component and architecture), its Release, and
// the signed InRelease and Release.gpg.
func (h *handler) build(r *http.Request, rp *repo.Repository, dist string, p *plan, hosted map[string]bool, e *openpgp.Entity) (map[string][]byte, error) {
	compSet, archSet := map[string]bool{}, map[string]bool{}
	for _, a := range defaultArches {
		archSet[a] = true
	}
	for _, l := range p.locals {
		compSet[l.comp] = true
		if l.arch != "all" {
			archSet[l.arch] = true
		}
	}
	for _, s := range p.remotes {
		for _, c := range fieldList(s.rel.fields, "Components") {
			compSet[c] = true
		}
	}
	compSet["main"] = true // always, so that a sources.list naming it keeps working when it is empty
	comps, arches := slices.Sorted(maps.Keys(compSet)), slices.Sorted(maps.Keys(archSet))
	slices.SortFunc(p.locals, func(a, b localPkg) int {
		return cmp.Or(cmp.Compare(a.name, b.name), cmp.Compare(a.version, b.version), cmp.Compare(a.arch, b.arch))
	})
	// The Release lists each Packages file uncompressed too, as apt looks indexes up by that name (and checks the
	// unpacked content against it), but only Packages.gz is served.
	files := map[string][]byte{}
	listed := map[string]sums{}
	for _, comp := range comps {
		for _, arch := range arches {
			name := comp + "/binary-" + arch + "/Packages"
			b, plain, err := h.packagesFile(r, dist, comp, arch, p, hosted)
			if err != nil {
				return nil, err
			}
			files[name+".gz"] = b
			listed[name+".gz"] = sumsOf(bytes.NewReader(b))
			listed[name] = plain
		}
	}
	date := p.date // from distDate
	var rel bytes.Buffer
	paragraph{{"Origin", "Stashyard"}, {"Label", label(rp)}, {"Suite", dist}, {"Codename", dist},
		{"Date", date.Format("Mon, 02 Jan 2006 15:04:05 UTC")}, {"Architectures", strings.Join(arches, " ")},
		{"Components", strings.Join(comps, " ")}, {"Description", "Stashyard apt repository " + label(rp)},
		{"No-Support-for-Architecture-all", "Packages"}}.write(&rel)
	names := slices.Sorted(maps.Keys(listed))
	rel.WriteString("MD5Sum:\n")
	for _, n := range names {
		fmt.Fprintf(&rel, " %x %d %s\n", listed[n].md5, listed[n].size, n)
	}
	rel.WriteString("SHA256:\n")
	for _, n := range names {
		fmt.Fprintf(&rel, " %x %d %s\n", listed[n].sha256, listed[n].size, n)
	}
	in, det, err := sign(e, rel.Bytes(), date)
	if err != nil {
		return nil, fmt.Errorf("sign the Release of %s: %w", dist, err)
	}
	files["Release"], files["InRelease"], files["Release.gpg"] = rel.Bytes(), in, det
	return files, nil
}

// packagesFile writes one component and architecture's Packages.gz: stored packages first, then remote members'
// stanzas, the first of each package version and architecture winning, without remote versions of packages hosted
// locally.
func (h *handler) packagesFile(r *http.Request, dist, comp, arch string, p *plan, hosted map[string]bool) ([]byte, sums, error) {
	var out bytes.Buffer
	gz := gzip.NewWriter(&out)
	plainMD5, plainSHA := md5.New(), sha256.New() // #nosec G401 -- see the import
	var plainSize int64
	zw := writerFunc(func(b []byte) (int, error) {
		plainMD5.Write(b)
		plainSHA.Write(b)
		plainSize += int64(len(b))
		return gz.Write(b)
	})
	seen := map[string]bool{}
	var b bytes.Buffer
	emit := func(s paragraph, name, version, a string) error {
		key := name + "\x00" + version + "\x00" + a
		if seen[key] {
			return nil
		}
		seen[key] = true
		b.Reset()
		s.write(&b)
		b.WriteByte('\n')
		_, err := zw.Write(b.Bytes())
		return err
	}
	for _, l := range p.locals {
		if l.comp == comp && (l.arch == arch || l.arch == "all") {
			if err := emit(l.stanza, l.name, l.version, l.arch); err != nil {
				return nil, sums{}, err
			}
		}
	}
	for _, s := range p.remotes {
		if !slices.Contains(fieldList(s.rel.fields, "Components"), comp) || !slices.Contains(fieldList(s.rel.fields, "Architectures"), arch) {
			continue
		}
		err := h.readUpstreamPackages(r.Context(), s, dist, comp+"/binary-"+arch+"/Packages", func(st paragraph) error {
			name, file := st.get("Package"), st.get("Filename")
			if hosted[name] || namesHosted(st, hosted) || file == "" || artifact.ValidatePath(file) != nil {
				return nil
			}
			for _, x := range s.chain {
				if h.svc.Auth.Authorize(r, x, file, auth.Read) != nil {
					return nil
				}
			}
			return emit(st, name, st.get("Version"), st.get("Architecture"))
		})
		if err != nil && !isNotFound(err) {
			return nil, sums{}, err
		}
	}
	if err := gz.Close(); err != nil {
		return nil, sums{}, err
	}
	return out.Bytes(), sums{md5: plainMD5.Sum(nil), sha256: plainSHA.Sum(nil), size: plainSize}, nil
}

// readUpstreamPackages reads a remote's Packages file (the fastest to unpack its Release lists) at the SHA-256 the
// pinned Release gives, so that what is read matches the inputs the distribution is kept under.
func (h *handler) readUpstreamPackages(ctx context.Context, s remoteSrc, dist, base string, fn func(paragraph) error) error {
	for _, ext := range []string{".gz", ".zst", ".xz", ""} { // the fastest to unpack first
		f, ok := s.rel.sha256[base+ext]
		if !ok {
			continue
		}
		a, err := h.pinned(ctx, s.rp, dist, base+ext, f)
		if err != nil {
			return err
		}
		return h.readPackages(ctx, a, ext, fn)
	}
	return fmt.Errorf("%w: the upstream Release of %s lists no %s", artifact.ErrNotFound, dist, base)
}

// readPackages reads a cached Packages file, compressed as its extension says.
func (h *handler) readPackages(ctx context.Context, a *artifact.Artifact, ext string, fn func(paragraph) error) error {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	var zr io.Reader = rc
	switch ext {
	case ".xz":
		zr, err = xz.NewReader(rc)
	case ".gz":
		zr, err = gzip.NewReader(rc)
	case ".zst":
		var d *zstd.Decoder
		if d, err = zstd.NewReader(rc, zstd.WithDecoderMaxMemory(unpack.MaxZstdWindow)); err == nil {
			defer d.Close()
			zr = d
		}
	}
	if err != nil {
		return fmt.Errorf("%s: %w", a.Path, err)
	}
	return readParagraphs(&capReader{r: zr, n: maxPackages}, fn)
}

// dist serves a distribution's files: passed through from the upstream for a remote, generated otherwise.
func (h *handler) dist(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dist, file string) {
	if !distRE.MatchString(dist) || artifact.ValidatePath(file) != nil {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	if err := h.svc.Auth.Authorize(r, rp, "", auth.Read); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind == repo.Remote {
		h.remoteDist(w, r, rp, dist, file)
		return
	}
	df, err := h.generate(r, rp, dist)
	if err != nil {
		h.fail(w, err)
		return
	}
	b, ok := df.files[file]
	if !ok {
		h.fail(w, fmt.Errorf("%w: %s", httpx.ErrNotFound, r.URL.Path))
		return
	}
	serveDoc(w, r, b, contentType(file))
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
		_, _ = w.Write(b) // #nosec G705 -- release files and indexes served with their own types and nosniff
	}
}

// sums are a file's size and the digests a Release lists.
type sums struct {
	md5, sha256 []byte
	size        int64
}

func sumsOf(r io.Reader) sums {
	m, h := md5.New(), sha256.New() // #nosec G401 -- see the import
	n, _ := io.Copy(io.MultiWriter(m, h), r)
	return sums{md5: m.Sum(nil), sha256: h.Sum(nil), size: n}
}

type writerFunc func([]byte) (int, error)

func (f writerFunc) Write(b []byte) (int, error) { return f(b) }

// namesHosted reports whether a stanza provides or replaces a package that a local member hosts: apt could pick it
// in place of the local package (dependency confusion through Provides and Replaces).
func namesHosted(st paragraph, hosted map[string]bool) bool {
	if len(hosted) == 0 {
		return false
	}
	for _, f := range []string{"Provides", "Replaces"} {
		for _, alt := range strings.FieldsFunc(st.get(f), func(r rune) bool { return r == ',' || r == '|' }) {
			n := strings.TrimSpace(alt)
			n, _, _ = strings.Cut(n, " ")
			n, _, _ = strings.Cut(n, "(")
			n, _, _ = strings.Cut(n, ":")
			if hosted[n] {
				return true
			}
		}
	}
	return false
}
