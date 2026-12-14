// SPDX-License-Identifier: Apache-2.0

package cran

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/md5" //nolint:gosec // R's indexes give MD5 sums
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"strings"
	"time"

	"github.com/infinitedepo/stashyard/internal/artifact"
	"github.com/infinitedepo/stashyard/internal/blob"
	"github.com/infinitedepo/stashyard/internal/db"
	"github.com/infinitedepo/stashyard/internal/pathmatch"
	"github.com/infinitedepo/stashyard/internal/remote"
	"github.com/infinitedepo/stashyard/internal/repo"
)

const (
	defaultMetadataTTL = 10 * time.Minute
	maxMetadata        = 64 << 20  // a compressed index
	maxIndex           = 512 << 20 // an index, uncompressed
	maxPackage         = 2 << 30
)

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

func allowed(cfg *repo.RemoteConfig, name string) bool {
	p := name + "/"
	return (len(cfg.Include) == 0 || pathmatch.Any(cfg.Include, p)) && !pathmatch.Any(cfg.Exclude, p)
}

func metadataTTL(rp *repo.Repository) time.Duration {
	if ttl := rp.Remote.MetadataTTL.Std(); ttl > 0 {
		return ttl
	}
	return defaultMetadataTTL
}

func upstreamURL(rp *repo.Repository, p string) string {
	return strings.TrimSuffix(rp.Remote.URL, "/") + "/" + p
}

// cachedIndex returns an upstream's index of a directory cached at p, parsed: cached for the metadata TTL, fetched
// once across the cluster when missing or older, and served from cache when the upstream is unreachable. An index
// is checked when it is fetched, and one that fails the check never replaces the cached one. Parsed indexes are
// kept by digest (parsed), so a cached index is read and parsed once, not on every request; a cached copy that
// cannot be parsed counts as missing.
func (h *handler) cachedIndex(ctx context.Context, rp *repo.Repository, p, link string) ([]record, error) {
	load := func(a *artifact.Artifact) ([]record, error) {
		if recs, ok := h.parsed.get(a.Digest); ok {
			return recs, nil
		}
		b, err := h.read(ctx, a, maxMetadata)
		if err != nil {
			return nil, err
		}
		recs, err := parseIndex(b)
		if err != nil {
			return nil, err
		}
		h.parsed.put(a.Digest, recs)
		return recs, nil
	}
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	var cached []record
	if a != nil {
		if cached, err = load(a); err != nil {
			if isNotFound(err) || errors.Is(err, errBadIndex) {
				a, cached = nil, nil
			} else {
				return nil, err
			}
		}
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a != nil && (fresh(a) || rp.Remote.Offline) {
		return cached, nil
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
		u, _, err := h.svc.Fetcher.Download(ctx, up, link, blob.Expect{Size: -1, MaxSize: maxMetadata})
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		b, err := h.readUpload(ctx, u)
		if err != nil {
			return err
		}
		recs, err := parseIndex(b)
		if err != nil {
			return fmt.Errorf("%w: %s: %v", remote.ErrUpstream, p, err) //nolint:errorlint // reported, not matched
		}
		if _, err = h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, artifact.PutOptions{ContentType: "application/gzip", Overwrite: true}); err != nil {
			return err
		}
		h.parsed.put(u.Digest, recs)
		return nil
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil), rp.Name+"\x00"+p, done, fetch); err != nil {
		if a == nil || errors.Is(err, remote.ErrNotFound) {
			return nil, err
		}
		h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
		return cached, nil
	}
	if a, err = h.svc.Artifacts.Get(ctx, rp.ID, p); err != nil {
		return nil, err
	}
	return load(a)
}

func (h *handler) read(ctx context.Context, a *artifact.Artifact, limit int64) ([]byte, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, limit))
}

func (h *handler) readUpload(ctx context.Context, u *blob.Upload) ([]byte, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return nil, err
	}
	defer func() { _ = rc.Close() }()
	return io.ReadAll(io.LimitReader(rc, maxMetadata))
}

// errBadIndex marks an index that cannot be read.
var errBadIndex = errors.New("not a CRAN index")

// parseIndex reads a gzipped index and keeps the entries the server can serve: valid names and versions, no
// repeated Package, Version or MD5sum field, in the directory itself (no Path).
func parseIndex(gz []byte) ([]record, error) {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return nil, fmt.Errorf("%w: not gzipped", errBadIndex)
	}
	b, err := io.ReadAll(io.LimitReader(zr, maxIndex+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBadIndex, err) //nolint:errorlint // reported, not matched
	}
	if len(b) > maxIndex {
		return nil, fmt.Errorf("%w: too large", errBadIndex)
	}
	all, err := parseDCF(b)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", errBadIndex, err) //nolint:errorlint // reported, not matched
	}
	recs := make([]record, 0, len(all))
	for _, rec := range all {
		if rec.get("Package") == "" || rec.get("Version") == "" {
			return nil, fmt.Errorf("%w: an entry without Package or Version", errBadIndex)
		}
		if nameRE.MatchString(rec.get("Package")) && versionRE.MatchString(rec.get("Version")) && rec.get("Path") == "" &&
			rec.count("Package") == 1 && rec.count("Version") == 1 && rec.count("MD5sum") <= 1 {
			recs = append(recs, rec)
		}
	}
	return recs, nil
}

// remoteIndex returns an upstream's index of a directory, with only the entries the server can serve, allowed by
// remote.include and remote.exclude.
func (h *handler) remoteIndex(ctx context.Context, rp *repo.Repository, dir string) ([]record, error) {
	recs, err := h.cachedIndex(ctx, rp, dirMeta+"/"+dir+"/PACKAGES.gz", upstreamURL(rp, dir+"/PACKAGES.gz"))
	if err != nil || (len(rp.Remote.Include) == 0 && len(rp.Remote.Exclude) == 0) {
		return recs, err
	}
	out := make([]record, 0, len(recs))
	for _, rec := range recs {
		if allowed(rp.Remote, rec.get("Package")) {
			out = append(out, rec)
		}
	}
	return out, nil
}

// unverifiedMark is the metadata of a package file cached without an MD5 to check it against.
var unverifiedMark = []byte(`{"unverified":true}`)

// unverified reports whether a package file was cached without an MD5 to check it against.
func unverified(a *artifact.Artifact) bool {
	var m struct {
		Unverified bool `json:"unverified"`
	}
	return json.Unmarshal(a.Metadata, &m) == nil && m.Unverified
}

// remoteFile returns a remote's package file: cached, or fetched from the upstream. A source package the upstream
// no longer has in src/contrib is fetched from src/contrib/Archive, as CRAN moves older versions there. A file the
// upstream's index lists with an MD5 is checked against it and kept for good; one it does not (an older version,
// or fetched while the index could not be read) cannot be checked: it is kept for the metadata TTL only, marked
// unverified, and checked once the index lists it.
func (h *handler) remoteFile(ctx context.Context, rp *repo.Repository, f pkgFile) (*artifact.Artifact, error) {
	p := f.path()
	if !allowed(rp.Remote, f.name) {
		return nil, fmt.Errorf("%w: %s is excluded", artifact.ErrNotFound, f.name)
	}
	a, err := h.svc.Artifacts.Get(ctx, rp.ID, p)
	if err != nil && !errors.Is(err, artifact.ErrNotFound) {
		return nil, err
	}
	if a != nil && !unverified(a) {
		return a, nil
	}
	want := ""
	if recs, err := h.remoteIndex(ctx, rp, f.dir); err == nil {
		for _, rec := range recs {
			if rec.get("Package") == f.name && rec.get("Version") == f.version {
				want = strings.ToLower(rec.get("MD5sum"))
			}
		}
	}
	fresh := func(a *artifact.Artifact) bool { return time.Since(a.UpdatedAt) < metadataTTL(rp) }
	if a != nil {
		switch {
		case want != "":
			// The index now lists it: keep it for good if it matches, else fetch it again.
			got, err := h.md5OfArtifact(ctx, a)
			if err != nil {
				return nil, err
			}
			if got == want {
				return h.svc.Artifacts.SetMetadata(ctx, rp.ID, p, a.Digest, json.RawMessage(`{}`))
			}
		case fresh(a) || rp.Remote.Offline:
			return a, nil
		}
	}
	if rp.Remote.Offline {
		return nil, fmt.Errorf("%w: %s", artifact.ErrNotFound, p)
	}
	up, err := h.upstream(rp)
	if err != nil {
		return nil, err
	}
	good := func(a *artifact.Artifact) bool { return !unverified(a) || (want == "" && fresh(a)) }
	done := func(ctx context.Context, conn db.Conn) (bool, error) {
		a, err := h.svc.Artifacts.With(conn).Get(ctx, rp.ID, p)
		if errors.Is(err, artifact.ErrNotFound) {
			return false, nil
		}
		return err == nil && good(a), err
	}
	fetch := func(ctx context.Context, conn db.Conn) error {
		exp := blob.Expect{Size: -1, MaxSize: maxPackage}
		u, _, err := h.svc.Fetcher.Download(ctx, up, upstreamURL(rp, p), exp)
		if errors.Is(err, remote.ErrNotFound) && f.dir == srcDir {
			u, _, err = h.svc.Fetcher.Download(ctx, up, upstreamURL(rp, srcDir+"/Archive/"+f.name+"/"+f.file()), exp)
		}
		if err != nil {
			return err
		}
		defer u.Discard(ctx)
		opts := artifact.PutOptions{ContentType: contentType(f), Overwrite: true,
			Package: &artifact.Package{PURL: purlOf(f.name, f.version)}}
		if want != "" {
			got, err := md5Of(ctx, u)
			if err != nil {
				return err
			}
			if got != want {
				return fmt.Errorf("%w: %s: MD5 %s, the index gives %s", remote.ErrUpstream, p, got, want)
			}
		} else {
			opts.Metadata = unverifiedMark
		}
		if _, err := h.svc.Artifacts.With(conn).Put(ctx, rp.ID, p, u, opts); err != nil {
			return err
		}
		h.svc.Log.Info("cached from upstream", "repo", rp.Name, "path", p, "digest", u.Digest, "size", u.Size, "verified", want != "")
		return nil
	}
	if err := h.svc.Fetcher.Once(remote.Revalidating(ctx, a != nil && want == ""), rp.Name+"\x00"+p+"\x00"+want, done, fetch); err != nil {
		if a != nil && want == "" && !errors.Is(err, remote.ErrNotFound) {
			h.svc.Log.Warn("upstream unavailable; serving the cached copy", "repo", rp.Name, "path", p, "err", err)
			return a, nil
		}
		return nil, err
	}
	if h.svc.Gate != nil {
		h.svc.Gate.Changed()
	}
	return h.svc.Artifacts.Get(ctx, rp.ID, p)
}

func (h *handler) md5OfArtifact(ctx context.Context, a *artifact.Artifact) (string, error) {
	rc, err := h.svc.Blobs.Open(ctx, a.Digest, a.Size, 0, a.Size)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	sum := md5.New() //nolint:gosec // R's indexes give MD5 sums
	if _, err := io.Copy(sum, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}

func md5Of(ctx context.Context, u *blob.Upload) (string, error) {
	rc, err := u.Open(ctx)
	if err != nil {
		return "", err
	}
	defer func() { _ = rc.Close() }()
	sum := md5.New() //nolint:gosec // R's indexes give MD5 sums
	if _, err := io.Copy(sum, rc); err != nil {
		return "", err
	}
	return hex.EncodeToString(sum.Sum(nil)), nil
}
