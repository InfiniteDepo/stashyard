// SPDX-License-Identifier: Apache-2.0

package apk

import (
	"bytes"
	"context"
	"crypto/rsa"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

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

// defaultMetadataTTL is how long a cached upstream index is served before it is fetched again.
const defaultMetadataTTL = 10 * time.Minute

// permanent marks cached files that never change upstream (packages checked against their index).
const permanent time.Duration = -1

const (
	maxIndex   = 64 << 20 // an upstream APKINDEX.tar.gz, and its APKINDEX unpacked
	maxPackage = 4 << 30  // a package
	maxKey     = 64 << 10 // a trusted public key
	keptChecks = 16       // how many parsed upstream indexes (for package checksums) are kept in memory
)

// errStale means an upstream file is not what the index that lists it says.
var errStale = errors.New("the upstream file does not match its index")

// unverifiedMark is the metadata of a package cached without an index to check it against.
var unverifiedMark = []byte(`{"unverified":true}`)

// The metadata is parsed, as the database stores it as jsonb and gives it back reformatted.
func unverified(a *artifact.Artifact) bool {
	var m struct {
		Unverified bool `json:"unverified"`
	}
	return json.Unmarshal(a.Metadata, &m) == nil && m.Unverified
}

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

// repoBase is the upstream's base URL, ending in "/" (https://dl-cdn.alpinelinux.org/alpine/).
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

// cached returns the upstream file at p (below the base, also where it is cached): cached, or fetched once across
// the cluster when missing or older than ttl, and checked (if check is set) before it is kept, so a file that fails
// the check never replaces the last good copy. A stale copy is served when the upstream is unreachable. When check
// is set, a copy cached unverified is neither fresh nor a fallback: it is fetched again and checked.
func (h *handler) cached(ctx context.Context, rp *repo.Repository, p string, ttl time.Duration, exp blob.Expect,
	opts artifact.PutOptions, check func(context.Context, *blob.Upload) error) (*artifact.Artifact, error) {
	if !allowed(rp.Remote, p) {
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	usable := func(a *artifact.Artifact) bool { return check == nil || !unverified(a) }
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
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, cachedA != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if cachedA != nil && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return cachedA, nil
		}
		return nil, err
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

// trustedKeys returns the keys a remote's upstream indexes must be signed with, by key name (none: not checked).
func (h *handler) trustedKeys(ctx context.Context, rp *repo.Repository) (map[string]*rsa.PublicKey, error) {
	out := map[string]*rsa.PublicKey{}
	page, err := h.svc.Artifacts.List(ctx, rp.ID, dirMeta+"/trusted/", "", 1000)
	if err != nil {
		return nil, err
	}
	for _, a := range page {
		b, err := h.readArtifact(ctx, a, maxKey)
		if err != nil {
			return nil, err
		}
		k, err := parsePublicKey(b)
		if err != nil {
			continue
		}
		out[strings.TrimPrefix(a.Path, dirMeta+"/trusted/")] = k
	}
	return out, nil
}

// remoteIndex returns a remote's upstream index for a directory (<dir>/APKINDEX.tar.gz), cached for the metadata
// TTL, and, if the remote has trusted keys, checked against them.
func (h *handler) remoteIndex(ctx context.Context, rp *repo.Repository, dir string) (*artifact.Artifact, *indexContent, error) {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil {
		return nil, nil, err
	}
	// A fetched index is checked before it replaces the cached one; the cached one again on use, as the trusted
	// keys may have changed since.
	check := func(ctx context.Context, u *blob.Upload) error {
		rc, err := u.Open(ctx)
		if err != nil {
			return err
		}
		defer func() { _ = rc.Close() }()
		b, err := io.ReadAll(io.LimitReader(rc, maxIndex))
		if err != nil {
			return err
		}
		c, err := h.parseIndex(u.Digest, b)
		if err != nil {
			return err
		}
		if len(keys) > 0 {
			return c.verify(keys)
		}
		return nil
	}
	a, err := h.cached(ctx, rp, dir+"/APKINDEX.tar.gz", metadataTTL(rp), blob.Expect{Size: -1, MaxSize: maxIndex},
		artifact.PutOptions{ContentType: "application/gzip"}, check)
	if err != nil {
		return nil, nil, err
	}
	c, err := h.parsedIndex(ctx, a)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, dir, err) //nolint:errorlint // upstream data
	}
	if len(keys) > 0 {
		if err := c.verify(keys); err != nil {
			return nil, nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, dir, err) //nolint:errorlint // upstream data
		}
	}
	return a, c, nil
}

// parsedIndex reads and parses a cached upstream index, memoized by its digest.
func (h *handler) parsedIndex(ctx context.Context, a *artifact.Artifact) (*indexContent, error) {
	h.mu.Lock()
	c := h.parsed[a.Digest]
	h.mu.Unlock()
	if c != nil {
		return c.content, nil
	}
	b, err := h.readArtifact(ctx, a, maxIndex)
	if err != nil {
		return nil, err
	}
	return h.parseIndex(a.Digest, b)
}

// parseIndex parses an upstream index and keeps it by digest (the last keptChecks).
func (h *handler) parseIndex(digest string, b []byte) (*indexContent, error) {
	h.mu.Lock()
	if c := h.parsed[digest]; c != nil {
		h.mu.Unlock()
		return c.content, nil
	}
	h.mu.Unlock()
	c, err := readSignedIndex(b, maxIndex)
	if err != nil {
		return nil, err
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	if len(h.parsed) >= keptChecks {
		oldest := ""
		for d, p := range h.parsed {
			if oldest == "" || p.order < h.parsed[oldest].order {
				oldest = d
			}
		}
		delete(h.parsed, oldest)
	}
	h.parsed[digest] = &parsedIdx{content: c, order: h.seq}
	return c, nil
}

// parsedIdx is a parsed upstream index, kept by digest.
type parsedIdx struct {
	content *indexContent
	order   int
}

// canResign refuses to merge a remote's index into a virtual repository's signed index when nothing vouches for
// it: the upstream's signature (trusted keys) or, without them, an https upstream.
func (h *handler) canResign(ctx context.Context, rp *repo.Repository) error {
	keys, err := h.trustedKeys(ctx, rp)
	if err != nil || len(keys) > 0 || strings.HasPrefix(rp.Remote.URL, "https://") {
		return err
	}
	return fmt.Errorf("%w: remote %s is plain http and has no trusted keys (PUT /apk/%s/trusted/<key name>), so a virtual repository will not sign its index",
		httpx.ErrBadRequest, rp.Name, rp.Name)
}

// checksumEntry is what an upstream index says about a package file.
type checksumEntry struct {
	checksum                    string
	size                        int64
	name, version, arch, origin string
}

// checksumIdx maps the package files of a directory to their upstream index entries.
type checksumIdx struct {
	key   string // repository, directory and index digest
	files map[string]checksumEntry
	order int
}

// checksums returns a directory's package entries from the remote's cached upstream index (fetched if missing).
func (h *handler) checksums(ctx context.Context, rp *repo.Repository, dir string) (*checksumIdx, error) {
	a, c, err := h.remoteIndex(ctx, rp, dir)
	if err != nil {
		return nil, err
	}
	key := strconv.FormatInt(rp.ID, 10) + "\x00" + dir + "\x00" + a.Digest
	h.mu.Lock()
	for _, idx := range h.checkIdx {
		if idx.key == key {
			h.mu.Unlock()
			return idx, nil
		}
	}
	h.mu.Unlock()
	idx := &checksumIdx{key: key, files: map[string]checksumEntry{}}
	err = readIndex(bytes.NewReader(c.index), func(e entry) error {
		n, v := e.get("P"), e.get("V")
		size, err := strconv.ParseInt(e.get("S"), 10, 64)
		if !nameRE.MatchString(n) || !versionRE.MatchString(v) || !strings.HasPrefix(e.get("C"), "Q1") || err != nil {
			return nil
		}
		idx.files[dir+"/"+fileName(n, v)] = checksumEntry{checksum: e.get("C"), size: size, name: n, version: v, arch: e.get("A"),
			origin: e.get("o")}
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %v", remote.ErrUpstream, dir, err) //nolint:errorlint // upstream data
	}
	h.mu.Lock()
	defer h.mu.Unlock()
	h.seq++
	idx.order = h.seq
	if len(h.checkIdx) >= keptChecks {
		var oldest int64 = -1
		for id, old := range h.checkIdx {
			if oldest < 0 || old.order < h.checkIdx[oldest].order {
				oldest = id
			}
		}
		delete(h.checkIdx, oldest)
	}
	h.checkIdx[int64(h.seq)] = idx
	return idx, nil
}

// remoteIndexServe passes an upstream index through, checked against the trusted keys if the remote has any.
func (h *handler) remoteIndexServe(w http.ResponseWriter, r *http.Request, rp *repo.Repository, dir string) {
	a, _, err := h.remoteIndex(r.Context(), rp, dir)
	if err != nil {
		h.fail(w, err)
		return
	}
	a.ContentType = "application/gzip"
	format.StreamArtifact(w, r, h.svc, a)
}

// remotePackage returns a package from the upstream. One its directory's upstream index lists is checked against
// the index (size, and the SHA-1 of its control section, which apk checks too) and its control section's datahash
// (the SHA-256 of the data section), and kept for good; one the index does
// not list cannot be checked, and is kept for the metadata TTL only, marked unverified.
func (h *handler) remotePackage(ctx context.Context, rp *repo.Repository, p string) (*artifact.Artifact, error) {
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err == nil && !unverified(a) {
		return a, nil
	}
	if !allowed(rp.Remote, p) { // before the index is fetched to check it
		return nil, fmt.Errorf("%w: %s is excluded by the remote's include and exclude patterns", artifact.ErrNotFound, p)
	}
	dir := p[:strings.LastIndex(p, "/")]
	idx, err := h.checksums(ctx, rp, dir)
	if err != nil && !isNotFound(err) {
		return nil, err
	}
	opts := artifact.PutOptions{ContentType: "application/vnd.apk"}
	exp := blob.Expect{Size: -1, MaxSize: maxPackage}
	ttl := permanent
	var check func(context.Context, *blob.Upload) error
	if e, ok := idx.lookup(p); ok {
		exp.Size = e.size
		opts.Package = &artifact.Package{PURL: purlOf(e.name, e.version, e.arch, e.origin, rp, p)}
		check = func(ctx context.Context, u *blob.Upload) error {
			rc, err := u.Open(ctx)
			if err != nil {
				return err
			}
			defer func() { _ = rc.Close() }()
			info, err := readPackage(rc)
			if err != nil {
				return err
			}
			if info.checksum != e.checksum {
				return fmt.Errorf("control checksum %s, the index lists %s", info.checksum, e.checksum)
			}
			// The control section (which the index vouches for) names the data section's SHA-256.
			if dh := info.get("datahash"); dh == "" || !strings.EqualFold(dh, info.dataHash) {
				return errors.New("the data section does not match the datahash in .PKGINFO")
			}
			return nil
		}
	} else {
		ttl, opts.Metadata = metadataTTL(rp), unverifiedMark
	}
	a, err = h.cached(ctx, rp, p, ttl, exp, opts, check)
	if err == nil && opts.Package != nil && h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return a, err
}

func (idx *checksumIdx) lookup(p string) (checksumEntry, bool) {
	if idx == nil {
		return checksumEntry{}, false
	}
	e, ok := idx.files[p]
	return e, ok
}

// trusted stores (PUT) or removes (DELETE) one of a remote's trusted keys, named as apk names it (the file name in
// /etc/apk/keys). Managing the remote is needed.
func (h *handler) trusted(w http.ResponseWriter, r *http.Request, rp *repo.Repository, name string) {
	ctx := r.Context()
	if rp.Kind != repo.Remote {
		h.fail(w, fmt.Errorf("%w: only remote repositories have trusted keys", httpx.ErrMethod))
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
	if !keyFileRE.MatchString(name) {
		h.fail(w, fmt.Errorf("%w: a key name ends in .rsa.pub, as in /etc/apk/keys", httpx.ErrBadRequest))
		return
	}
	p := dirMeta + "/trusted/" + name
	if r.Method == http.MethodDelete {
		if err := h.svc.Artifacts.Delete(ctx, rp.ID, p); err != nil {
			h.fail(w, err)
			return
		}
		h.svc.Audit.Audit(r, "artifact.delete", rp.Name+"/"+p, true, nil)
		w.WriteHeader(http.StatusNoContent)
		return
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, maxKey+1))
	if err != nil {
		h.fail(w, err)
		return
	}
	if _, err := parsePublicKey(b); err != nil || len(b) > maxKey {
		h.fail(w, fmt.Errorf("%w: not an RSA public key in PEM form", httpx.ErrBadRequest))
		return
	}
	upl, err := h.svc.Blobs.Ingest(ctx, bytes.NewReader(b), blob.Expect{Size: int64(len(b))})
	if err != nil {
		h.fail(w, err)
		return
	}
	defer upl.Discard(ctx)
	if _, err := h.svc.Artifacts.Put(ctx, rp.ID, p, upl, artifact.PutOptions{ContentType: "application/x-pem-file",
		Overwrite: true, UploadedBy: h.svc.Auth.Actor(r)}); err != nil {
		h.fail(w, err)
		return
	}
	h.svc.Audit.Audit(r, "artifact.upload", rp.Name+"/"+p, true, nil)
	w.WriteHeader(http.StatusNoContent)
}
