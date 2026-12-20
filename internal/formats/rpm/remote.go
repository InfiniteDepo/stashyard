// SPDX-License-Identifier: Apache-2.0

package rpm

import (
	"bytes"
	"compress/bzip2"
	"compress/gzip"
	"context"
	"crypto/sha1" // #nosec G505 -- older repositories name files by SHA-1; checked, not trusted for anything else
	"crypto/sha256"
	"crypto/sha512"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"hash"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ProtonMail/go-crypto/openpgp"
	"github.com/klauspost/compress/zstd"
	"github.com/ulikunitz/xz"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/auth"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/format"
	"github.com/infinitedepo/stashyard/internal/httpx"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	// defaultMetadataTTL is how long a cached repomd.xml is served before it is fetched again.
	defaultMetadataTTL = 10 * time.Minute
	// permanent marks cached files that never change (checked against a checksum).
	permanent time.Duration = -1

	maxRepomd     = 4 << 20   // repomd.xml and its signature
	maxMetadata   = 1 << 30   // a metadata file as stored
	maxUnpacked   = 2 << 30   // a metadata file unpacked
	maxZstdWindow = 128 << 20 // a zstd stream's window (zstd allows streams to ask for 512 MiB), as unpack.MaxZstdWindow
	maxPackage    = 16 << 30  // a package
	maxKeyring    = 1 << 20   // a trusted keyring
	keptIndexes   = 8         // parsed upstream package lists kept in memory
)

// errStale means an upstream file is not what the metadata that lists it says.
var errStale = errors.New("the upstream file does not match its checksum")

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

// allowed applies the remote's include and exclude patterns to a path below the upstream's base.
func allowed(cfg *repo.RemoteConfig, p string) bool {
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

// repoBase is the upstream's base URL, ending in "/".
func repoBase(rp *repo.Repository) string { return strings.TrimSuffix(rp.Remote.URL, "/") + "/" }

func escapePath(p string) string {
	segs := strings.Split(p, "/")
	for i, s := range segs {
		segs[i] = url.PathEscape(s)
	}
	return strings.Join(segs, "/")
}

func (h *handler) readArtifact(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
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

// newHash returns a hash for a repository metadata checksum type.
func newHash(typ string) (hash.Hash, error) {
	switch typ {
	case "sha256":
		return sha256.New(), nil
	case "sha512":
		return sha512.New(), nil
	case "sha384":
		return sha512.New384(), nil
	case "sha224":
		return sha256.New224(), nil
	case "sha", "sha1":
		return sha1.New(), nil // #nosec G401 -- see the import
	}
	return nil, fmt.Errorf("unsupported checksum type %q", typ)
}

// checksum is a file's expected checksum (type and hex value), as metadata lists it.
type checksum struct{ typ, value string }

func (c checksum) String() string { return c.typ + ":" + strings.ToLower(c.value) }

// matches checks an upload against the checksum.
func (c checksum) matches(ctx context.Context, u *blob.Upload) error {
	if c.typ == "sha256" {
		if u.Digest != "sha256:"+strings.ToLower(c.value) {
			return fmt.Errorf("SHA-256 %s, the metadata lists %s", strings.TrimPrefix(u.Digest, "sha256:"), c.value)
		}
		return nil
	}
	hs, err := newHash(c.typ)
	if err != nil {
		return err
	}
	rc, err := u.Open(ctx)
	if err != nil {
		return err
	}
	defer func() { _ = rc.Close() }()
	if _, err := io.Copy(hs, rc); err != nil {
		return err
	}
	if got := hex.EncodeToString(hs.Sum(nil)); !strings.EqualFold(got, c.value) {
		return fmt.Errorf("%s %s, the metadata lists %s", c.typ, got, c.value)
	}
	return nil
}

// cached returns the upstream file at p (below the base, also where it is cached): cached, or fetched once across
// the cluster when missing, older than ttl or not checked against want; a fetched file is checked (against want,
// and by check) before it replaces the cached copy. A stale copy is served when the upstream is unreachable, but
// never one that does not match want, or one cached unverified when a check is asked for.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p string, ttl time.Duration, exp blob.Expect,
	opts artifact.PutOptions, want *checksum, check func(context.Context, *blob.Upload) error) (*artifact.Artifact, error) {
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	verifies := want != nil || check != nil
	usable := func(a *artifact.Artifact) bool {
		m := metaOfArtifact(a)
		return (want == nil || m.Want == want.String()) && (!verifies || !m.Unverified)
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
		if b, err := json.Marshal(cacheMeta{Want: want.String()}); err == nil {
			opts.Metadata = b
		}
		if want.typ == "sha256" {
			exp.Digest = "sha256:" + strings.ToLower(want.value)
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
				return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, p, err) //nolint:errorlint // reported, not matched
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

// trustedKeys returns the keyring a remote's repomd.xml must be signed with, or nil if it has none.
func (h *handler) trustedKeys(ctx context.Context, rp *repo.Repository) (openpgp.EntityList, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, trustedPath)
	if errors.Is(err, artifact.ErrNotFound) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	b, err := h.readArtifact(ctx, a, maxKeyring)
	if err != nil {
		return nil, err
	}
	return readKeyring(b)
}

// upstreamRepo is a remote's repomd.xml for a directory: parsed, checked against the trusted keyring if the
// remote has one.
type upstreamRepo struct {
	md     *repomd
	repomd *artifact.Artifact
	asc    *artifact.Artifact // nil without a trusted keyring
}

// remoteRepomd returns a remote's repomd.xml for a directory, cached for the metadata TTL and served from cache
// when the upstream is unreachable. A fetched repomd.xml must parse and, with a trusted keyring, verify against the
// upstream's repomd.xml.asc, fetched with it, before both replace the cached copies; the files the old repomd.xml
// listed and the new one does not are then deleted. The cached pair is checked again on use (the keyring may have
// changed since).
func (h *handler) remoteRepomd(ctx context.Context, rp *repo.Repository, dir string) (*upstreamRepo, error) {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil {
		return nil, err
	}
	base := join(dir, repodataDir) + "/"
	mdPath, ascPath := base+"repomd.xml", base+"repomd.xml.asc"
	if !allowed(rp.Remote, mdPath) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, mdPath)
	}
	ttl := metadataTTL(rp)
	load := func() (*upstreamRepo, error) {
		out := &upstreamRepo{}
		var err error
		if out.repomd, err = h.svc.Artifacts.Get(ctx, rp.ID, mdPath); err != nil {
			return nil, err
		}
		doc, err := h.readArtifact(ctx, out.repomd, maxRepomd)
		if err != nil {
			return nil, err
		}
		if keys != nil {
			if out.asc, err = h.svc.Artifacts.Get(ctx, rp.ID, ascPath); err != nil {
				return nil, fmt.Errorf("%w: %s: no cached signature", remote.ErrUpstream, mdPath)
			}
			sig, err := h.readArtifact(ctx, out.asc, maxRepomd)
			if err != nil {
				return nil, err
			}
			if err := checkSignature(keys, doc, sig); err != nil {
				return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, mdPath, err) //nolint:errorlint // upstream data
			}
		}
		if out.md, err = parseRepomd(doc); err != nil {
			return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, mdPath, err) //nolint:errorlint // upstream data
		}
		return out, nil
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < ttl }
	cachedMd, err := h.svc.Artifacts.Get(ctx, rp.ID, mdPath)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if cachedMd != nil && (fresh(cachedMd) || rp.Remote.Offline) {
		if out, err := load(); err == nil || rp.Remote.Offline {
			return out, err
		}
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, mdPath)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, mdPath)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && fresh(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		arts := h.svc.Artifacts.With(conn)
		exp := blob.Expect{Size: -1, MaxSize: maxRepomd}
		read := func(u *blob.Upload) ([]byte, error) {
			rc, err := u.Open(ctx)
			if err != nil {
				return nil, err
			}
			defer func() { _ = rc.Close() }()
			return io.ReadAll(io.LimitReader(rc, maxRepomd))
		}
		var ascU *blob.Upload
		var sig []byte
		if keys != nil {
			if ascU, _, err = h.svc.Fetcher.Download(ctx, up, repoBase(rp)+escapePath(ascPath), exp); err != nil {
				return err
			}
			defer ascU.Discard(ctx)
			if sig, err = read(ascU); err != nil {
				return err
			}
		}
		mdU, _, err := h.svc.Fetcher.Download(ctx, up, repoBase(rp)+escapePath(mdPath), exp)
		if err != nil {
			return err
		}
		defer mdU.Discard(ctx)
		doc, err := read(mdU)
		if err != nil {
			return err
		}
		md, err := parseRepomd(doc)
		if err != nil {
			return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, mdPath, err) //nolint:errorlint // upstream data
		}
		if keys != nil {
			if err := checkSignature(keys, doc, sig); err != nil {
				return fmt.Errorf("%w: %w: %s: %v", remote.ErrUpstream, errStale, mdPath, err) //nolint:errorlint // upstream data
			}
			if _, err := arts.Put(ctx, rp.ID, ascPath, ascU, artifact.PutOptions{ContentType: "application/pgp-signature", Overwrite: true}); err != nil {
				return err
			}
		}
		if _, err := arts.Put(ctx, rp.ID, mdPath, mdU, artifact.PutOptions{ContentType: "application/xml", Overwrite: true}); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", mdPath, "digest", mdU.Digest)
		// Files the new repomd.xml no longer lists are superseded: delete them.
		listed := map[string]bool{}
		for _, d := range md.Data {
			listed[d.Location.Href] = true
		}
		page, err := arts.List(ctx, rp.ID, base, "", 1000)
		if err != nil {
			return err
		}
		for _, a := range page {
			name := strings.TrimPrefix(a.Path, base)
			if strings.Contains(name, "/") || strings.HasPrefix(name, "repomd.xml") || listed[repodataDir+"/"+name] {
				continue
			}
			if err := arts.Delete(ctx, rp.ID, a.Path); err != nil && !errors.Is(err, artifact.ErrNotFound) {
				return err
			}
		}
		return nil
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cachedMd != nil), rp.Name+"\x00"+mdPath, done, fetch); err != nil {
		if cachedMd != nil && !errors.Is(err, remote.ErrNotFound) {
			if out, lerr := load(); lerr == nil {
				h.svc.Log.Warn("upstream unavailable or invalid; serving the cached repomd.xml", "repo", rp.Name, "path", mdPath, "err", err)
				return out, nil
			}
		}
		return nil, err
	}
	return load()
}

// metadataFile returns a file a remote's repomd.xml lists, checked against the checksum and size it lists there.
func (h *handler) metadataFile(ctx context.Context, rp *repo.Repository, dir string, d repoData) (*artifact.Artifact, error) {
	name, ok := strings.CutPrefix(d.Location.Href, repodataDir+"/")
	if !ok || name == "" || strings.Contains(name, "/") || strings.HasPrefix(name, "repomd.xml") {
		return nil, fmt.Errorf("%w: repomd.xml lists %q outside repodata/", remote.ErrUpstream, d.Location.Href)
	}
	exp := blob.Expect{Size: -1, MaxSize: maxMetadata}
	if d.Size > 0 {
		exp.Size = d.Size
	}
	return h.cached(ctx, rp, join(dir, repodataDir)+"/"+name, permanent, exp, artifact.PutOptions{ContentType: contentType(name)},
		&checksum{typ: d.Checksum.Type, value: strings.TrimSpace(d.Checksum.Value)}, nil)
}

func contentType(name string) string {
	switch {
	case strings.HasSuffix(name, ".xml"):
		return "application/xml"
	case strings.HasSuffix(name, ".gz"):
		return "application/gzip"
	case strings.HasSuffix(name, ".asc"), strings.HasSuffix(name, ".key"):
		return "text/plain"
	}
	return "application/octet-stream"
}

// unpack opens a metadata file stored compressed (by its name's extension), capped at maxUnpacked.
func unpack(name string, r io.Reader) (io.ReadCloser, error) {
	var zr io.Reader
	var closer func()
	var err error
	switch {
	case strings.HasSuffix(name, ".gz"):
		var g *gzip.Reader
		if g, err = gzip.NewReader(r); err == nil {
			zr, closer = g, func() { _ = g.Close() }
		}
	case strings.HasSuffix(name, ".xz"):
		zr, err = xz.NewReader(r)
	case strings.HasSuffix(name, ".zst"):
		var d *zstd.Decoder
		if d, err = zstd.NewReader(r, zstd.WithDecoderMaxMemory(maxZstdWindow)); err == nil {
			zr, closer = d, d.Close
		}
	case strings.HasSuffix(name, ".bz2"):
		zr = bzip2.NewReader(r)
	case strings.HasSuffix(name, ".xml"), strings.HasSuffix(name, ".yaml"):
		zr = r
	default:
		return nil, fmt.Errorf("unsupported metadata compression: %s", name)
	}
	if err != nil {
		return nil, err
	}
	return &capReader{r: zr, n: maxUnpacked, close: closer}, nil
}

// capReader fails once more than n bytes are read through it.
type capReader struct {
	r     io.Reader
	n     int64
	close func()
}

func (c *capReader) Read(p []byte) (int, error) {
	n, err := c.r.Read(p)
	if c.n -= int64(n); c.n < 0 {
		return n, errors.New("metadata file too large unpacked")
	}
	return n, err
}

func (c *capReader) Close() error {
	if c.close != nil {
		c.close()
	}
	return nil
}

// openMetadata opens a remote's metadata file of a type, unpacked; it returns nil, nil if the upstream has none.
func (h *handler) openMetadata(ctx context.Context, rp *repo.Repository, dir string, up *upstreamRepo, typ string) (io.ReadCloser, string, error) {
	d, ok := up.md.data(typ)
	if !ok {
		return nil, "", nil
	}
	a, err := h.metadataFile(ctx, rp, dir, d)
	if err != nil {
		return nil, "", err
	}
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, "", err
	}
	zr, err := unpack(d.Location.Href, rc)
	if err != nil {
		_ = rc.Close()
		return nil, "", fmt.Errorf("%w: %v", remote.ErrUpstream, err) //nolint:errorlint // upstream data
	}
	return struct {
		io.Reader
		io.Closer
	}{zr, closers{zr, rc}}, a.Digest, nil
}

type closers []io.Closer

func (c closers) Close() error {
	for _, x := range c {
		_ = x.Close()
	}
	return nil
}

// pkgEntry is what an upstream primary.xml says about a package file.
type pkgEntry struct {
	sum                         checksum
	size                        int64
	name, epoch, ver, rel, arch string
	sourceRPM                   string
}

// pkgIndex maps the package files of a remote directory (by path below the remote) to their primary.xml entries.
type pkgIndex struct {
	files map[string]pkgEntry
	order int
}

// packages returns a remote directory's package entries, from its cached primary.xml (fetched if missing).
func (h *handler) packages(ctx context.Context, rp *repo.Repository, dir string) (*pkgIndex, error) {
	up, err := h.remoteRepomd(ctx, rp, dir)
	if err != nil {
		return nil, err
	}
	d, ok := up.md.data("primary")
	if !ok {
		return nil, fmt.Errorf("%w: %s lists no primary metadata", remote.ErrUpstream, join(dir, "repodata/repomd.xml"))
	}
	key := strconv.FormatInt(rp.ID, 10) + "\x00" + dir + "\x00" + d.Checksum.Value
	h.mu.Lock()
	idx := h.pkgIdx[key]
	h.mu.Unlock()
	if idx != nil {
		return idx, nil
	}
	v, err, _ := h.building.Do("packages\x00"+key, func() (any, error) {
		ctx := context.WithoutCancel(ctx)
		rc, _, err := h.openMetadata(ctx, rp, dir, up, "primary")
		if err != nil {
			return nil, err
		}
		defer func() { _ = rc.Close() }()
		idx := &pkgIndex{files: map[string]pkgEntry{}}
		err = eachPackage(rc, func(p *upstreamPkg) error {
			href := p.Location.Href
			if p.Location.Base != "" || href == "" || strings.HasPrefix(href, "/") || strings.Contains(href, "..") || strings.Contains(href, "://") {
				return nil
			}
			idx.files[join(dir, href)] = pkgEntry{sum: checksum{typ: p.Checksum.Type, value: strings.TrimSpace(p.Checksum.Value)},
				size: p.Size.Package, name: p.Name, epoch: p.Version.Epoch, ver: p.Version.Ver, rel: p.Version.Rel, arch: p.Arch,
				sourceRPM: p.SourceRPM}
			return nil
		})
		if err != nil {
			return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, dir, err) //nolint:errorlint // upstream data
		}
		h.mu.Lock()
		defer h.mu.Unlock()
		h.seq++
		idx.order = h.seq
		if len(h.pkgIdx) >= keptIndexes {
			oldest := ""
			for k, old := range h.pkgIdx {
				if oldest == "" || old.order < h.pkgIdx[oldest].order {
					oldest = k
				}
			}
			delete(h.pkgIdx, oldest)
		}
		h.pkgIdx[key] = idx
		return idx, nil
	})
	if err != nil {
		return nil, err
	}
	return v.(*pkgIndex), nil
}

// remotePackage returns a package from the upstream. One that the primary.xml of a directory above it lists (the
// remote's root, or a directory whose repomd.xml has been fetched through the remote) is checked against its
// checksum and size there, and kept for good; one no such primary.xml lists cannot be checked, and is kept for the
// metadata TTL only, marked unverified, and checked once a primary.xml lists it.
func (h *handler) remotePackage(ctx context.Context, rp *repo.Repository, p string) (*artifact.Artifact, error) {
	if a, err := h.svc.Artifacts.Get(ctx, rp.ID, p); err == nil && metaOfArtifact(a).Want != "" {
		return a, nil
	}
	if !allowed(rp.Remote, p) { // before any primary.xml is fetched to check it
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	var entry *pkgEntry
	segs := strings.Split(p, "/")
	for i := len(segs) - 1; i >= 0 && entry == nil; i-- {
		dir := strings.Join(segs[:i], "/")
		if dir != "" {
			if _, err := h.svc.Artifacts.Get(ctx, rp.ID, join(dir, "repodata/repomd.xml")); err != nil {
				continue
			}
		}
		idx, err := h.packages(ctx, rp, dir)
		if err != nil {
			if isNotFound(err) {
				continue
			}
			return nil, err
		}
		if e, ok := idx.files[p]; ok {
			entry = &e
		}
	}
	opts := artifact.PutOptions{ContentType: "application/x-rpm"}
	exp := blob.Expect{Size: -1, MaxSize: maxPackage}
	if entry == nil {
		// The file name has no epoch: the package URL is read from the package itself when it is served (place).
		opts.Metadata, _ = json.Marshal(cacheMeta{Unverified: true})
		return h.cached(ctx, rp, p, metadataTTL(rp), exp, opts, nil, nil)
	}
	if entry.size > 0 {
		exp.Size = entry.size
	}
	opts.Package = &artifact.Package{PURL: purlOf(entry.name, entry.epoch, entry.ver, entry.rel, entry.arch, entry.sourceRPM,
		distroOf(rp))}
	a, err := h.cached(ctx, rp, p, permanent, exp, opts, &entry.sum, nil)
	if err == nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return a, err
}

// remoteRepodata serves a remote's repomd.xml (and its signature) and the files it lists.
func (h *handler) remoteRepodata(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir, name string) {
	ctx := r.Context()
	if name == "repomd.xml.key" { // the upstream's own key, if it publishes one there
		a, err := h.cached(ctx, rp, join(dir, repodataDir)+"/"+name, metadataTTL(rp), blob.Expect{Size: -1, MaxSize: maxKeyring},
			artifact.PutOptions{ContentType: "text/plain"}, nil, nil)
		if err != nil {
			h.fail(w, err)
			return
		}
		format.StreamArtifact(w, r, h.svc, a)
		return
	}
	up, err := h.remoteRepomd(ctx, rp, dir)
	if err != nil {
		h.fail(w, err)
		return
	}
	var a *artifact.Artifact
	switch name {
	case "repomd.xml":
		a = up.repomd
	case "repomd.xml.asc":
		if a = up.asc; a == nil {
			a, err = h.cached(ctx, rp, join(dir, repodataDir)+"/"+name, metadataTTL(rp), blob.Expect{Size: -1, MaxSize: maxRepomd},
				artifact.PutOptions{ContentType: "application/pgp-signature"}, nil, nil)
		}
	default:
		d, ok := up.md.file(name)
		if !ok {
			h.fail(w, fmt.Errorf("%w: the upstream's repomd.xml does not list %s", httpx.ErrNotFound, name))
			return
		}
		a, err = h.metadataFile(ctx, rp, dir, d)
	}
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = contentType(name)
	format.StreamArtifact(w, r, h.svc, a)
}

// canResign refuses to merge a remote's metadata into a virtual repository's signed metadata when nothing vouches
// for it: the upstream's signature (a trusted keyring) or, without one, an https upstream.
func (h *handler) canResign(ctx context.Context, rp *repo.Repository) error {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil || keys != nil || strings.HasPrefix(rp.Remote.URL, "https://") {
		return err
	}
	return fmt.Errorf("%w: remote %s is plain http and has no trusted keyring (PUT /rpm/%s/trusted.gpg), so a virtual repository will not sign its metadata",
		httpx.ErrBadRequest, rp.Name, rp.Name)
}

// trusted stores (PUT) or removes (DELETE) a remote's trusted keyring. Managing the remote is needed.
func (h *handler) trusted(w http.ResponseWriter, r *http.Request, rp *repo.Repository) {
	ctx := r.Context()
	if rp.Kind != repo.Remote {
		h.fail(w, fmt.Errorf("%w: only remote repositories have a trusted keyring", httpx.ErrMethod))
		return
	}
	if h.svc.Auth.Actor(r) == "anonymous" {
		h.fail(w, fmt.Errorf("%w: log in to manage the repository", auth.ErrUnauthenticated))
		return
	}
	if err := auth.AuthorizeEverywhereWith(h.svc.Auth, r, rp, auth.Manage); err != nil {
		h.fail(w, err)
		return
	}
	if r.Method == http.MethodDelete {
		if err := h.svc.Artifacts.Delete(ctx, rp.ID, trustedPath); err != nil {
			h.fail(w, err)
			return
		}
		h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+trustedPath, true, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxKeyring+1))
	if err != nil {
		h.fail(w, err)
		return
	}
	if len(b) > maxKeyring {
		h.fail(w, fmt.Errorf("%w: the keyring is larger than 1 MiB", httpx.ErrBadRequest))
		return
	}
	if _, err := readKeyring(b); err != nil {
		h.fail(w, fmt.Errorf("%w: %v", httpx.ErrBadRequest, err)) //nolint:errorlint // a 400
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	if _, err := h.svc.Artifacts.Put(ctx, rp.ID, trustedPath, upl, artifact.PutOptions{ContentType: "application/pgp-keys",
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r)}); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+trustedPath, true, nil)
	w.WriteHeader(http.StatusNoContent)
}
