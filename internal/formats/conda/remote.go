// SPDX-License-Identifier: Apache-2.0

package conda

import (
	"compress/bzip2"
	"context"
	"crypto/md5" // #nosec G501 -- conda records name older packages by MD5; checked, not trusted for anything else
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash/maphash"
	"io"
	"net/http"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/klauspost/compress/zstd"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// defaultMetadataTTL is how long a cached repodata.json is served before it is fetched again.
	defaultMetadataTTL = 10 * time.Minute
	// permanent marks cached files that never change (packages checked against their record).
	permanent time.Duration = -1

	maxRepodata = 2 << 30  // a repodata.json as stored
	maxUnpacked = 8 << 30  // a repodata.json unpacked
	maxPackage  = 16 << 30 // a package
	keptIndexes = 8        // remotes' package checksum indexes kept in memory
	maxRecord   = 1 << 20  // one token or package record of a repodata.json
)

// errStale means an upstream file is not what its record says.
var errStale = errors.New("the upstream file does not match its record")

func (h *handler) upstream(rp *repo.Repository) (remote.Upstream, error) {
	cfg := rp.Remote
	up := remote.Upstream{Label: rp.Name, Username: cfg.Username, Timeout: cfg.Timeout.Std(), RateLimitWait: cfg.RateLimitWait.Std(), RedirectHosts: cfg.FileHosts}
	if sealed := cfg.SealedPassword(); sealed != "" {
		var err error
		if up.Password, err = h.svc.Repos.OpenPassword(sealed); err != nil {
			return up, fmt.Errorf("upstream password for %s: %w", rp.Name, err)
		}
	}
	return up, nil
}

func allowed(cfg *repo.RemoteConfig, p string) bool {
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

func repoBase(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") + "/" }

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

// cacheMeta is a cached upstream file's metadata: the checksum it was checked against, or that it was not.
type cacheMeta struct {
	Want       string `json:"want,omitempty"`
	Unverified bool   `json:"unverified,omitempty"`
}

// metaOfArtifact parses a cached file's metadata (the database stores it as jsonb and gives it back reformatted).
func metaOfArtifact(a *artifact.Artifact) cacheMeta {
	var m cacheMeta
	_ = json.Unmarshal(a.Metadata, &m)
	return m
}

// checksum is a package's expected checksum: sha256 or md5, in hex.
type checksum struct{ typ, value string }

func (c checksum) String() string { return c.typ + ":" + c.value }

func (c checksum) matches(ctx context.Context, u *blob.Upload) error {
	if c.typ == "sha256" {
		if u.Digest != "sha256:"+c.value {
			return fmt.Errorf("SHA-256 %s, the record lists %s", strings.TrimPrefix(u.Digest, "sha256:"), c.value)
		}
		return nil
	}
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	hs := md5.New() // #nosec G401 -- see the import
	if _, err := io.Copy(hs, rc); err != nil {
		return err
	}
	if got := hex.EncodeToString(hs.Sum(nil)); got != c.value {
		return fmt.Errorf("MD5 %s, the record lists %s", got, c.value)
	}
	return nil
}

// cached returns the upstream file at p (below the base, also where it is cached): cached, or fetched once across
// the cluster when missing, older than ttl or not checked against want; a fetched file is checked against want
// before it replaces the cached copy. A stale copy is served when the upstream is unreachable, but never one that
// does not match want.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p string, ttl time.Duration, exp blob.Expect,
	opts artifact.PutOptions, want *checksum, check func(context.Context, *blob.Upload) error) (*artifact.Artifact, error) {
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	usable := func(a *artifact.Artifact) bool {
		m := metaOfArtifact(a)
		return want == nil || (m.Want == want.String() && !m.Unverified)
	}
	fresh := func(a *artifact.Artifact) bool {
		return usable(a) && (ttl == permanent || time.Since(a.UpdatedAt) < ttl)
	}
	cachedA, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if cachedA != nil && !usable(cachedA) {
		cachedA = nil
	}
	if cachedA != nil && (fresh(cachedA) || rp.Remote.Offline) {
		return cachedA, nil
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	if want != nil {
		opts.Metadata, _ = json.Marshal(cacheMeta{Want: want.String()})
		if want.typ == "sha256" {
			exp.Digest = "sha256:" + want.value
		}
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		u, _, err := h.svc.Fetcher.Download(ctx, up, repoBase(rp)+escapePath(p), exp)
		if errors.Is(err, blob.ErrDigestMismatch) || errors.Is(err, blob.ErrSizeMismatch) {
			return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, p, err) //nolint:errorlint // reported, not matched
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		if want != nil {
			if err := want.matches(ctx, u); err != nil {
				return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, p, err) //nolint:errorlint // reported, not matched
			}
		}
		if check != nil {
			if err := check(ctx, u); err != nil {
				return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
			}
		}
		opts.Overwrite = true
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size)
		return nil
	}
	key := rp.Name + "\x00" + p
	if want != nil {
		key += "\x00" + want.String()
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cachedA != nil && want == nil), key, done, fetch); err != nil {
		if cachedA != nil && want == nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cachedA, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// remoteIndexServe passes an upstream index file through, cached for the metadata TTL.
func (h *handler) remoteIndexServe(w http.ResponseWriter, r *http.Request, rp *repo.Repository, p string) {
	a, err := h.cached(r.Context(), rp, p, metadataTTL(rp), blob.Expect{Size: -1, MaxSize: maxRepodata},
		artifact.PutOptions{ContentType: contentType(p)}, nil, checkIndex(p))
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentType(p)
	format.StreamArtifact(w, r, h.svc, a)
}

func contentType(p string) string {
	switch {
	case strings.HasSuffix(p, ".json"):
		return "application/json"
	case strings.HasSuffix(p, ".zst"):
		return "application/zstd"
	case strings.HasSuffix(p, ".bz2"):
		return "application/x-bzip2"
	}
	return "application/octet-stream"
}

// channeldata serves a remote's channeldata.json; local and virtual channels have none (clients do not need it).
func (h *handler) channeldata(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	if err := h.authorizeRead(r, rp); err != nil {
		h.fail(w, err)
		return
	}
	if rp.Kind != repo.Remote {
		h.fail(w, fmt.Errorf("%w: only remote channels pass channeldata.json through", httpx.ErrNotFound))
		return
	}
	h.remoteIndexServe(w, r, rp, "channeldata.json")
}

// upstreamRepodata returns a remote subdir's cached repodata: repodata.json.zst (fetched for the metadata TTL), or
// repodata.json if the upstream has no zstd form; zst tells which.
func (h *handler) upstreamRepodata(ctx context.Context, rp *repo.Repository, subdir string) (*artifact.Artifact, bool, error) {
	exp := blob.Expect{Size: -1, MaxSize: maxRepodata}
	p := subdir + "/repodata.json.zst"
	a, err := h.cached(ctx, rp, p, metadataTTL(rp), exp, artifact.PutOptions{ContentType: "application/zstd"}, nil, checkIndex(p))
	if !isNotFound(err) {
		return a, true, err
	}
	p = subdir + "/repodata.json"
	a, err = h.cached(ctx, rp, p, metadataTTL(rp), exp, artifact.PutOptions{ContentType: "application/json"}, nil, checkIndex(p))
	return a, false, err
}

// openRepodata opens a cached repodata blob, unpacked.
func (h *handler) openRepodata(ctx context.Context, digest string, size int64, zst bool) (io.ReadCloser, error) {
	rc, err := h.svc.Blobs.Open(ctx, digest, size, 0, size)
	if err != nil {
		return nil, err
	}
	r, closeFn, err := unpacked(rc, zst)
	if err != nil {
		_ = rc.Close()
		return nil, err
	}
	return struct {
		io.Reader
		io.Closer
	}{r, closeFunc(func() error { closeFn(); return rc.Close() })}, nil
}

// unpacked returns a reader of r's unpacked content, capped.
func unpacked(r io.Reader, zst bool) (io.Reader, func(), error) {
	if !zst {
		return &capReader{r: r, n: maxUnpacked}, func() {}, nil
	}
	d, err := zstd.NewReader(r, zstd.WithDecoderMaxMemory(1<<30))
	if err != nil {
		return nil, nil, err
	}
	return &capReader{r: d, n: maxUnpacked}, d.Close, nil
}

// checkIndex returns the check an upstream index file passes before it replaces the cached copy: repodata decodes
// as repodata (from its compressed form), and channeldata.json as JSON. A file that fails keeps the last good copy
// in use.
func checkIndex(p string) func(context.Context, *blob.Upload) error {
	return func(ctx context.Context, u *blob.Upload) error {
		rc, err := u.Open(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		var r io.Reader
		closeFn := func() {}
		switch {
		case strings.HasSuffix(p, ".zst"):
			if r, closeFn, err = unpacked(rc, true); err != nil {
				return err
			}
		case strings.HasSuffix(p, ".bz2"):
			r = &capReader{r: bzip2.NewReader(rc), n: maxUnpacked}
		default:
			r, _, _ = unpacked(rc, false)
		}
		defer closeFn()
		if strings.HasPrefix(path.Base(p), "channeldata.json") {
			lr := &boundedReader{r: r}
			d := json.NewDecoder(lr)
			bound := func() { lr.max = max(lr.n, d.InputOffset()+maxRecord+4096) }
			bound()
			if t, err := d.Token(); err != nil || t != json.Delim('{') {
				return errors.New("channeldata.json is not a JSON object")
			}
			for d.More() {
				if err := skipValue(func() (json.Token, error) { bound(); return d.Token() }); err != nil {
					return fmt.Errorf("invalid channeldata.json: %w", err)
				}
			}
			return nil
		}
		return eachRecord(r, func(string, string, json.RawMessage) error { return nil })
	}
}

type closeFunc func() error

func (f closeFunc) Close() error { return f() }

// eachRecord reads a repodata.json's package records in order: the section ("packages" or "packages.conda"), the
// file name and the raw record.
func eachRecord(r io.Reader, fn func(section, file string, rec json.RawMessage) error) error {
	// Every token and value is bounded as it is read, so one huge value (a record, or a skipped field such as
	// "removed") cannot make the decoder buffer it whole.
	lr := &boundedReader{r: r}
	d := json.NewDecoder(lr)
	bound := func() { lr.max = max(lr.n, d.InputOffset()+maxRecord+4096) }
	token := func() (json.Token, error) { bound(); return d.Token() }
	bound()
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return errors.New("repodata.json is not a JSON object")
	}
	for d.More() {
		t, err := token()
		if err != nil {
			return fmt.Errorf("invalid repodata.json: %w", err)
		}
		key, _ := t.(string)
		if key != "packages" && key != "packages.conda" {
			if err := skipValue(token); err != nil {
				return fmt.Errorf("invalid repodata.json: %w", err)
			}
			continue
		}
		t, err = token()
		if err == nil && t == nil { // "packages": null
			continue
		}
		if err != nil || t != json.Delim('{') {
			return fmt.Errorf("invalid repodata.json: %s is not an object", key)
		}
		for d.More() {
			t, err := token()
			if err != nil {
				return fmt.Errorf("invalid repodata.json: %w", err)
			}
			file, _ := t.(string)
			var rec json.RawMessage
			bound()
			if err := d.Decode(&rec); err != nil {
				return fmt.Errorf("invalid repodata.json: %w", err)
			}
			if err := fn(key, file, rec); err != nil {
				return err
			}
		}
		if _, err := token(); err != nil {
			return fmt.Errorf("invalid repodata.json: %w", err)
		}
	}
	return nil
}

// skipValue reads past one JSON value token by token, without buffering it.
func skipValue(token func() (json.Token, error)) error {
	depth := 0
	for {
		t, err := token()
		if err != nil {
			return err
		}
		switch t {
		case json.Delim('{'), json.Delim('['):
			depth++
		case json.Delim('}'), json.Delim(']'):
			depth--
		}
		if depth == 0 {
			return nil
		}
	}
}

// boundedReader fails a read past max bytes into the stream.
type boundedReader struct {
	r      io.Reader
	n, max int64
}

var errTooLarge = errors.New("a value is too large")

func (b *boundedReader) Read(p []byte) (int, error) {
	if b.n >= b.max {
		return 0, errTooLarge
	}
	if int64(len(p)) > b.max-b.n {
		p = p[:b.max-b.n]
	}
	n, err := b.r.Read(p)
	b.n += int64(n)
	return n, err
}

// record is what the server needs of a repodata record.
type record struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Build   string `json:"build"`
	SHA256  string `json:"sha256"`
	MD5     string `json:"md5"`
	Size    int64  `json:"size"`
}

// pkgSum is a package's checksum and size in a remote's compact index.
type pkgSum struct {
	sha256 [32]byte
	md5    [16]byte
	hasSHA bool
	size   int64
}

// pkgIndex maps a remote subdir's package files, by a keyed hash of their names, to their checksums: conda-forge's
// largest subdirs list close to a million packages, too many to keep their names.
type pkgIndex struct {
	digest string // of the repodata.json it was read from
	files  map[uint64]pkgSum
	order  int
}

var indexSeed = maphash.MakeSeed()

func fileKey(file string) uint64 { return maphash.String(indexSeed, file) }

// lookup returns a file's checksum.
func (idx *pkgIndex) lookup(file string) (*checksum, int64, bool) {
	if idx == nil {
		return nil, 0, false
	}
	s, ok := idx.files[fileKey(file)]
	if !ok {
		return nil, 0, false
	}
	if s.hasSHA {
		return &checksum{typ: "sha256", value: hex.EncodeToString(s.sha256[:])}, s.size, true
	}
	return &checksum{typ: "md5", value: hex.EncodeToString(s.md5[:])}, s.size, true
}

// packages returns a remote subdir's checksum index. A file found in the index already built is not looked up
// again (a channel's files never change); on a miss the index is rebuilt from the current repodata.json, if it
// changed since.
func (h *handler) packages(ctx context.Context, rp *repo.Repository, subdir, file string) (*checksum, int64, bool, error) {
	key := fmt.Sprintf("%d\x00%s", rp.ID, subdir)
	h.mu.Lock()
	idx := h.pkgIdx[key]
	h.mu.Unlock()
	if c, size, ok := idx.lookup(file); ok {
		return c, size, true, nil
	}
	v, err, _ := h.building.Do("packages\x00"+key, func() (any, error) {
		ctx := context.WithoutCancel(ctx)
		a, zst, err := h.upstreamRepodata(ctx, rp, subdir)
		if err != nil {
			return nil, err
		}
		digest := a.Digest
		rc, err := h.openRepodata(ctx, a.Digest, a.Size, zst)
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		h.mu.Lock()
		old := h.pkgIdx[key]
		h.mu.Unlock()
		if old != nil && old.digest == digest {
			return old, nil
		}
		idx := &pkgIndex{digest: digest, files: map[uint64]pkgSum{}}
		err = eachRecord(rc, func(_, file string, raw json.RawMessage) error {
			var rec record
			if json.Unmarshal(raw, &rec) != nil {
				return nil
			}
			if n, v, b, _, ok := splitFile(file); !ok || n != rec.Name || v != rec.Version || b != rec.Build {
				return nil // a record that does not match its file name is not listed
			}
			s := pkgSum{size: rec.Size}
			if b, err := hex.DecodeString(rec.SHA256); err == nil && len(b) == 32 {
				copy(s.sha256[:], b)
				s.hasSHA = true
			} else if b, err := hex.DecodeString(rec.MD5); err == nil && len(b) == 16 {
				copy(s.md5[:], b)
			} else {
				return nil
			}
			idx.files[fileKey(file)] = s
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %s/repodata.json: %v", remote.ErrUpstream, subdir, err) //nolint:errorlint // upstream data
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		idx.order = h.seq
		if _, ok := h.pkgIdx[key]; !ok && len(h.pkgIdx) >= keptIndexes {
			oldest := ""
			for k, o := range h.pkgIdx {
				if oldest == "" || o.order < h.pkgIdx[oldest].order {
					oldest = k
				}
			}
			delete(h.pkgIdx, oldest)
		}
		h.pkgIdx[key] = idx
		return idx, nil
	})
	if err != nil {
		return nil, 0, false, err
	}
	c, size, ok := v.(*pkgIndex).lookup(file)
	return c, size, ok, nil
}

// remotePackage returns a package from the upstream. One the subdir's repodata.json lists is checked against its
// SHA-256 (or MD5) and size there, and kept for good; one it does not list cannot be checked, and is kept for the
// metadata TTL only, marked unverified, and checked once a repodata.json lists it.
func (h *handler) remotePackage(ctx context.Context, rp *repo.Repository, subdir, file string) (*artifact.Artifact, error) {
	p := subdir + "/" + file
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil && metaOfArtifact(a).Want != "" {
		return a, nil
	}
	want, size, ok, err := h.packages(ctx, rp, subdir, file)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	opts := artifact.PutOptions{ContentType: "application/octet-stream"}
	if n, v, b, ext, okName := splitFile(file); okName {
		opts.Package = &artifact.Package{PURL: purlOf(n, v, b, subdir, ext)}
	}
	exp := blob.Expect{Size: -1, MaxSize: maxPackage}
	if !ok {
		opts.Metadata, _ = json.Marshal(cacheMeta{Unverified: true})
		return h.cached(ctx, rp, p, metadataTTL(rp), exp, opts, nil, nil)
	}
	if size > 0 {
		exp.Size = size
	}
	a, err := h.cached(ctx, rp, p, permanent, exp, opts, want, nil)
	if err == nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return a, err
}
